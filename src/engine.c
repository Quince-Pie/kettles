#include "engine.h"
#include "genl.h"
#include "keyring.h"
#include "profile.h"
#include "tls_backend.h"
#include "uring.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdckdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Staging buffer sizes per concurrent handshake slot (covers full TLS 1.3 cert chains) */

constexpr size_t HS_RX_BUF_CAP = 20'480;
constexpr size_t HS_TX_BUF_CAP = 20'480;
/* +64B / +128B cache-line color offsets prevent 4 KiB L1D cache-set aliasing across slots */
constexpr size_t HS_RX_STRIDE = 20'544;
constexpr size_t HS_SLOT_STRIDE = 41'088;
constexpr size_t HS_MAX_RECORD_LEN = 18'432;
constexpr uint16_t NL_PBUF_BGID = 0;
constexpr uint32_t NL_PBUF_COUNT = 32;
constexpr uint32_t NL_PBUF_SIZE = 16'384;
constexpr uint32_t NL_PBUF_MIN_LEFT = 4'096;

enum FixedSlot : uint32_t {
    FIXED_NL_MCAST = 0,
    FIXED_NL_RPC = 1,
    FIXED_SIGNALFD = 2,
    FIXED_SLOT_COUNT = 3,
};

enum UringTagKind : uint8_t {
    TAG_NONE = 0,
    TAG_NL_READY = 1,
    TAG_NL_RPC_RECV = 2,
    TAG_NL_ACCEPT_SEND = 3,
    TAG_SIGNALFD = 4,
    TAG_HS_RECV_PEEK = 5,
    TAG_HS_RECV_EXACT = 6,
    TAG_HS_RECV_DRAIN = 7,
    TAG_HS_SEND = 8,
    TAG_HS_CANCEL = 9,
    TAG_FINAL_DRAIN = 10,
    TAG_FINAL_SEND = 11,
    TAG_FINAL_ULP = 12,
    TAG_FINAL_TX = 13,
    TAG_FINAL_RX = 14,
    TAG_FINAL_NOPAD = 15,
    TAG_FINAL_DONE = 16,
    TAG_FINAL_CLOSE = 17,
    TAG_ERR_DONE = 18,
    TAG_ERR_CLOSE = 19,
};

[[nodiscard]] static inline uint64_t pack_tag(enum UringTagKind kind, uint32_t gen,
                                              uint32_t slot) KTLS_UNSEQUENCED
{
    return ((uint64_t)kind << 56) | (((uint64_t)gen & 0xFFFF'FFFFULL) << 24) |
           ((uint64_t)slot & 0xFF'FFFFULL);
}

[[nodiscard]] static inline enum UringTagKind tag_kind(uint64_t ud) KTLS_UNSEQUENCED
{
    return (enum UringTagKind)(ud >> 56);
}

[[nodiscard]] static inline uint32_t tag_gen(uint64_t ud) KTLS_UNSEQUENCED
{
    return (uint32_t)((ud >> 24) & 0xFFFF'FFFFULL);
}

[[nodiscard]] static inline uint32_t tag_slot(uint64_t ud) KTLS_UNSEQUENCED
{
    return (uint32_t)(ud & 0xFF'FFFFULL);
}

[[nodiscard]] static inline int64_t mono_now_ns(void)
{
    struct timespec ts = {};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((int64_t)ts.tv_sec * 1'000'000'000LL) + (int64_t)ts.tv_nsec;
}

enum SlotState : uint8_t {
    SLOT_FREE = 0,
    SLOT_ACTIVE = 1,
    SLOT_FINALIZING_OK = 2,
    SLOT_CANCELING = 3,
    SLOT_FINALIZING_ERR = 4,
};

enum RxMode : uint8_t {
    RX_MODE_PEEK = 0,
    RX_MODE_EXACT = 1,
    RX_MODE_DIRECT = 2,
};

/* Shared immutable setsockopt payloads (avoids per-slot dirty cache-line storage) */
static char g_ulp_tls_name[4] = "tls";
static uint32_t g_no_pad_one = 1U;

struct HandshakeSlot {
    /* Cache line 0 (64 bytes): hot CQE dispatch & Flight 1/2 state-machine fields */
    alignas(KTLS_CACHE_LINE) struct TlsBackendConn *tls_conn;
    uint8_t *rx_buf;
    uint8_t *tx_buf;
    uint32_t gen;
    int32_t sockfd;
    uint32_t rx_len;           /* bytes currently valid in rx_buf */
    uint32_t rx_pos;           /* bytes consumed so far */
    uint32_t tx_len;           /* outbound flight length in tx_buf */
    uint32_t tx_sent;          /* bytes already sent */
    uint32_t linked_drain_len; /* pending drain length for active linked chain */
    enum SlotState state;
    enum RxMode rx_mode;
    enum TlsRole role;
    enum HandshakeAuthMode auth_mode;
    bool recv_inflight;
    bool send_inflight;
    bool linked_send;
    bool stepped;
    bool handshake_complete;
    bool want_write;
    bool is_bench_slot;
    enum UringTagKind final_last_tag;

    /* Cache line 1 (<= 64 bytes): finalization / cancellation / timing metadata */
    int64_t start_ns;
    int64_t deadline_ns;
    struct TlsBackendCtx *slot_ctx;
    uint32_t exact_base_len; /* base offset in rx_buf for inflight exact recv */
    uint32_t exact_req_len;
    uint32_t pending_drain;
    uint32_t final_send_len;
    uint32_t final_drain_len;
    uint32_t err_code; /* positive Linux errno for error path */
    uint32_t bench_pair_idx;
    uint32_t done_nl_len;
    bool cancel_inflight;

    /* Cold payloads */
    struct TlsHandshakeResult hs_res;
    uint8_t done_nl_buf[64];
    char peername[64];
};

struct RetiredTlsCtx {
    struct TlsBackendCtx *ctx;
    uint32_t refs;
};

struct DaemonEngine {
    struct Uring ring;
    const struct TlsBackendOps *tls_ops;
    struct TlsBackendCtx *tls_ctx;
    struct RetiredTlsCtx *retired_ctxs;
    size_t retired_count;
    size_t retired_cap;
    uint32_t tls_ctx_refs;
    struct HandshakeSlot *slots;
    uint8_t *io_slab;
    size_t io_slab_bytes;
    uint32_t *free_stack;
    struct TlsBackendConn **deferred_conns;

    /* Telemetry */
    uint64_t stat_accepted;
    uint64_t stat_succeeded;
    uint64_t stat_failed;
    uint64_t stat_timeouts;

    struct UringPbufGroup nl_pbuf;

    int nl_mcast_fd;
    int nl_rpc_fd;
    int sig_fd;
    uint32_t accept_req_len;
    uint32_t nl_seq;
    uint32_t accept_inflight;
    uint32_t max_slots;
    uint32_t active_slots;
    uint32_t free_top;
    uint32_t deferred_count;
    uint32_t wave_sends;
    uint32_t wave_finals;

    struct GenlHandshakeFamily genl_fam;
    struct KettlesConfig cfg;

    bool defer_conn_destroy;
    bool stop_requested;
    bool reload_requested;
    uint8_t accept_req_buf[64];
};

/* ============================================================================
 * Slot Pool Lifecycle & Atomic kTLS Finalization Chain
 * ============================================================================ */

[[nodiscard]] static int alloc_slot_pool(struct DaemonEngine eng[restrict static 1],
                                         uint32_t max_slots)
{
    size_t raw_slab = 0;
    if (ckd_mul(&raw_slab, (size_t)max_slots, HS_SLOT_STRIDE)) {
        return -EOVERFLOW;
    }
    size_t slab_rem = raw_slab % KTLS_PAGE_SIZE;
    size_t slab_bytes = raw_slab;
    if (slab_rem != 0U && ckd_add(&slab_bytes, raw_slab, KTLS_PAGE_SIZE - slab_rem)) {
        return -EOVERFLOW;
    }
    if (slab_bytes == 0U) {
        slab_bytes = KTLS_PAGE_SIZE;
    }

    struct HandshakeSlot *slots =
        aligned_alloc(KTLS_CACHE_LINE, (size_t)max_slots * sizeof(struct HandshakeSlot));
    if (slots == nullptr) {
        return -ENOMEM;
    }
    memset(slots, 0, (size_t)max_slots * sizeof(struct HandshakeSlot));

    uint8_t *slab = aligned_alloc(KTLS_PAGE_SIZE, slab_bytes);
    if (slab == nullptr) {
        free_aligned_sized(slots, KTLS_CACHE_LINE,
                           (size_t)max_slots * sizeof(struct HandshakeSlot));
        return -ENOMEM;
    }

    uint32_t *free_stack = calloc(max_slots, sizeof(uint32_t));
    struct TlsBackendConn **deferred_conns =
        (struct TlsBackendConn **)calloc(max_slots, sizeof(struct TlsBackendConn *));
    if (free_stack == nullptr || deferred_conns == nullptr) {
        free(free_stack);
        free((void *)deferred_conns);
        free_aligned_sized(slab, KTLS_PAGE_SIZE, slab_bytes);
        free_aligned_sized(slots, KTLS_CACHE_LINE,
                           (size_t)max_slots * sizeof(struct HandshakeSlot));
        return -ENOMEM;
    }

    bool prefault = max_slots <= 512U;
    for (uint32_t i = 0; i < max_slots; ++i) {
        slots[i].sockfd = -1;
        slots[i].rx_buf = slab + ((size_t)i * HS_SLOT_STRIDE);
        slots[i].tx_buf = slots[i].rx_buf + HS_RX_STRIDE;
        if (prefault) {
            *(volatile uint8_t *)slots[i].rx_buf = 0;
            *(volatile uint8_t *)(slots[i].rx_buf + KTLS_PAGE_SIZE) = 0;
            *(volatile uint8_t *)slots[i].tx_buf = 0;
            *(volatile uint8_t *)(slots[i].tx_buf + KTLS_PAGE_SIZE) = 0;
        }
        free_stack[i] = max_slots - 1U - i;
    }

    eng->slots = slots;
    eng->io_slab = slab;
    eng->io_slab_bytes = slab_bytes;
    eng->free_stack = free_stack;
    eng->deferred_conns = deferred_conns;
    eng->max_slots = max_slots;
    eng->active_slots = 0;
    eng->free_top = max_slots;
    eng->deferred_count = 0;
    eng->wave_sends = 0;
    eng->wave_finals = 0;
    eng->defer_conn_destroy = false;
    return 0;
}

static void free_slot_pool(struct DaemonEngine eng[restrict static 1])
{
    if (eng->deferred_conns != nullptr) {
        for (uint32_t i = 0; i < eng->deferred_count; ++i) {
            if (eng->deferred_conns[i] != nullptr) {
                eng->tls_ops->conn_destroy(eng->deferred_conns[i]);
            }
        }
        free_sized((void *)eng->deferred_conns,
                   (size_t)eng->max_slots * sizeof(struct TlsBackendConn *));
        eng->deferred_conns = nullptr;
        eng->deferred_count = 0;
    }
    if (eng->free_stack != nullptr) {
        free_sized(eng->free_stack, (size_t)eng->max_slots * sizeof(uint32_t));
        eng->free_stack = nullptr;
        eng->free_top = 0;
    }
    if (eng->slots != nullptr) {
        for (uint32_t i = 0; i < eng->max_slots; ++i) {
            if (eng->slots[i].tls_conn != nullptr) {
                eng->tls_ops->conn_destroy(eng->slots[i].tls_conn);
                eng->slots[i].tls_conn = nullptr;
            }
            kdf_wipe_blob(&eng->slots[i].hs_res.tx_blob);
            kdf_wipe_blob(&eng->slots[i].hs_res.rx_blob);
            if (eng->slots[i].sockfd >= 0) {
                close(eng->slots[i].sockfd);
                eng->slots[i].sockfd = -1;
            }
        }
        free_aligned_sized(eng->slots, KTLS_CACHE_LINE,
                           (size_t)eng->max_slots * sizeof(struct HandshakeSlot));
        eng->slots = nullptr;
    }
    if (eng->io_slab != nullptr) {
        memset_explicit(eng->io_slab, 0, eng->io_slab_bytes);
        free_aligned_sized(eng->io_slab, KTLS_PAGE_SIZE, eng->io_slab_bytes);
        eng->io_slab = nullptr;
        eng->io_slab_bytes = 0;
    }
}

[[nodiscard]] static const char *cipher_suite_name(enum Tls13CipherSuite suite) KTLS_UNSEQUENCED
{
    switch (suite) {
    case TLS13_CS_AES_128_GCM_SHA256:
        return "TLS_AES_128_GCM_SHA256";
    case TLS13_CS_AES_256_GCM_SHA384:
        return "TLS_AES_256_GCM_SHA384";
    case TLS13_CS_CHACHA20_POLY1305_SHA256:
        return "TLS_CHACHA20_POLY1305_SHA256";
    case TLS13_CS_AES_128_CCM_SHA256:
        return "TLS_AES_128_CCM_SHA256";
    default:
        return "unknown";
    }
}

[[nodiscard]] static const char *role_name(enum TlsRole role) KTLS_UNSEQUENCED
{
    return role == TLS_ROLE_SERVER ? "server" : "client";
}

[[nodiscard]] static const char *handshake_auth_name(const struct HandshakeSlot *s) KTLS_UNSEQUENCED
{
    if (s->hs_res.matched_psk_serial != 0U || s->auth_mode == HS_AUTH_PSK) {
        return "psk";
    }
    if (s->role == TLS_ROLE_SERVER) {
        return s->hs_res.peer_authenticated ? "mtls" : "tls";
    }
    return s->auth_mode == HS_AUTH_X509 ? "mtls" : "tls";
}

static void release_slot_ctx_ref(struct DaemonEngine eng[restrict static 1],
                                 struct HandshakeSlot s[restrict static 1])
{
    struct TlsBackendCtx *ctx = s->slot_ctx;
    if (ctx == nullptr) {
        return;
    }
    s->slot_ctx = nullptr;
    if (ctx == eng->tls_ctx) {
        if (eng->tls_ctx_refs > 0U) {
            eng->tls_ctx_refs--;
        }
        return;
    }
    for (size_t i = 0; i < eng->retired_count; ++i) {
        if (eng->retired_ctxs[i].ctx == ctx) {
            if (eng->retired_ctxs[i].refs > 0U) {
                eng->retired_ctxs[i].refs--;
            }
            return;
        }
    }
}

static void reap_retired_ctxs(struct DaemonEngine eng[restrict static 1])
{
    size_t i = 0;
    while (i < eng->retired_count) {
        if (eng->retired_ctxs[i].refs == 0U) {
            eng->tls_ops->ctx_destroy(eng->retired_ctxs[i].ctx);
            eng->retired_ctxs[i] = eng->retired_ctxs[eng->retired_count - 1U];
            eng->retired_count--;
        } else {
            i++;
        }
    }
}

static void destroy_all_retired_ctxs(struct DaemonEngine eng[restrict static 1])
{
    if (eng->retired_ctxs != nullptr) {
        for (size_t i = 0; i < eng->retired_count; ++i) {
            if (eng->retired_ctxs[i].ctx != nullptr) {
                eng->tls_ops->ctx_destroy(eng->retired_ctxs[i].ctx);
            }
        }
        free_sized(eng->retired_ctxs, eng->retired_cap * sizeof(*eng->retired_ctxs));
        eng->retired_ctxs = nullptr;
        eng->retired_count = 0;
        eng->retired_cap = 0;
    }
}

[[nodiscard]] static int retire_current_ctx(struct DaemonEngine eng[restrict static 1])
{
    if (eng->tls_ctx == nullptr) {
        return 0;
    }
    if (eng->tls_ctx_refs == 0U) {
        eng->tls_ops->ctx_destroy(eng->tls_ctx);
        eng->tls_ctx = nullptr;
        return 0;
    }
    if (eng->retired_count == eng->retired_cap) {
        size_t new_cap = eng->retired_cap == 0U ? 4U : eng->retired_cap * 2U;
        struct RetiredTlsCtx *grown = realloc(eng->retired_ctxs, new_cap * sizeof(*grown));
        if (grown == nullptr) {
            return -ENOMEM;
        }
        eng->retired_ctxs = grown;
        eng->retired_cap = new_cap;
    }
    eng->retired_ctxs[eng->retired_count++] = (struct RetiredTlsCtx){
        .ctx = eng->tls_ctx,
        .refs = eng->tls_ctx_refs,
    };
    eng->tls_ctx = nullptr;
    eng->tls_ctx_refs = 0U;
    return 0;
}

[[nodiscard]] static struct HandshakeSlot *
acquire_free_slot(struct DaemonEngine eng[restrict static 1], uint32_t out_idx[restrict static 1])
{
    if (__builtin_expect(eng->free_top == 0U, 0)) {
        return nullptr;
    }
    uint32_t idx = eng->free_stack[--eng->free_top];
    struct HandshakeSlot *s = &eng->slots[idx];
    s->gen++;
    s->tls_conn = nullptr;
    s->slot_ctx = nullptr;
    s->peername[0] = '\0';
    s->hs_res.kex_group = nullptr;
    s->hs_res.error_detail = nullptr;
    s->hs_res.cipher_suite = TLS13_CS_UNKNOWN;
    s->hs_res.positive_errno = 0;
    s->hs_res.peer_authenticated = false;
    s->hs_res.has_peer_cert_hash = false;
    s->hs_res.matched_psk_serial = 0;
    s->rx_len = 0;
    s->rx_pos = 0;
    s->tx_len = 0;
    s->tx_sent = 0;
    s->exact_base_len = 0;
    s->exact_req_len = 0;
    s->linked_drain_len = 0;
    s->final_send_len = 0;
    s->final_drain_len = 0;
    s->done_nl_len = 0;
    s->err_code = 0;
    s->sockfd = -1;
    s->state = SLOT_ACTIVE;
    s->rx_mode = RX_MODE_PEEK;
    s->final_last_tag = TAG_NONE;
    s->recv_inflight = false;
    s->send_inflight = false;
    s->linked_send = false;
    s->cancel_inflight = false;
    s->handshake_complete = false;
    s->want_write = false;
    s->stepped = false;
    s->is_bench_slot = false;
    s->pending_drain = 0;
    eng->active_slots++;
    *out_idx = idx;
    return s;
}

static void release_slot(struct DaemonEngine eng[restrict static 1],
                         struct HandshakeSlot s[restrict static 1])
{
    TracyCZoneN(zone, "release_slot", true);
    if (s->tls_conn != nullptr) {
        if (eng->defer_conn_destroy && eng->deferred_count < eng->max_slots) {
            eng->deferred_conns[eng->deferred_count++] = s->tls_conn;
        } else {
            eng->tls_ops->conn_destroy(s->tls_conn);
        }
        s->tls_conn = nullptr;
    }
    if (s->hs_res.tx_blob.len > 0U) {
        kdf_wipe_blob(&s->hs_res.tx_blob);
    }
    if (s->hs_res.rx_blob.len > 0U) {
        kdf_wipe_blob(&s->hs_res.rx_blob);
    }
    if (__builtin_expect(s->slot_ctx != nullptr, 0)) {
        release_slot_ctx_ref(eng, s);
    }
    s->sockfd = -1;
    s->recv_inflight = false;
    s->send_inflight = false;
    s->linked_send = false;
    s->cancel_inflight = false;
    s->gen++;
    if (s->state != SLOT_FREE) {
        s->state = SLOT_FREE;
        if (eng->active_slots > 0U) {
            eng->active_slots--;
        }
        eng->free_stack[eng->free_top++] = (uint32_t)(s - eng->slots);
    }
    TracyCZoneEnd(zone);
}

/* Flush SQ if fewer than `need` free SQE slots remain before queuing an atomic link chain. */
[[nodiscard]] static inline int ensure_sq_space(struct Uring ring[restrict static 1], uint32_t need)
{
    if (__builtin_expect(ring->sq_entries - (ring->sq_tail_cached - ring->sq_head_cached) >= need,
                         1)) {
        return 0;
    }
    ring->sq_head_cached = atomic_load_explicit(ring->sq_head, memory_order_acquire);
    if (ring->sq_entries - (ring->sq_tail_cached - ring->sq_head_cached) >= need) {
        return 0;
    }
    int rc = uring_submit_and_wait(ring, 0, -1, 0);
    if (rc < 0) {
        return rc;
    }
    if (__builtin_expect(ring->sq_entries - (ring->sq_tail_cached - ring->sq_head_cached) < need,
                         0)) {
        return -ENOSPC;
    }
    return rc;
}

/* Fast inlined SQE helpers avoiding cross-TU call overhead on the critical reactor path. */
[[nodiscard]] static inline struct K618UringSqe *
eng_get_sqe_fast(struct Uring ring[restrict static 1])
{
    uint32_t next = ring->sq_tail_cached;
    struct K618UringSqe *sqe = &ring->sqes[next & ring->sq_mask];
    *sqe = (struct K618UringSqe){};
    ring->sq_tail_cached = next + 1U;
    ring->sq_pending++;
    return sqe;
}

static inline void eng_prep_recv(struct K618UringSqe sqe[restrict static 1], int fd, void *buf,
                                 uint32_t len, uint32_t msg_flags, uint16_t ioprio,
                                 uint8_t sqe_flags, uint64_t user_data)
{
    sqe->opcode = URING_OP_RECV;
    sqe->flags = sqe_flags;
    sqe->ioprio = ioprio;
    sqe->fd = fd;
    sqe->addr = (uint64_t)(uintptr_t)buf;
    sqe->len = len;
    sqe->msg_flags = msg_flags;
    sqe->user_data = user_data;
}

static inline void eng_prep_send(struct K618UringSqe sqe[restrict static 1], int fd,
                                 const void *buf, uint32_t len, uint32_t msg_flags, uint16_t ioprio,
                                 uint8_t sqe_flags, uint64_t user_data)
{
    sqe->opcode = URING_OP_SEND;
    sqe->flags = sqe_flags;
    sqe->ioprio = ioprio;
    sqe->fd = fd;
    sqe->addr = (uint64_t)(uintptr_t)buf;
    sqe->len = len;
    sqe->msg_flags = msg_flags;
    sqe->user_data = user_data;
}

static inline void eng_prep_setsockopt(struct K618UringSqe sqe[restrict static 1], int fd,
                                       int level, int optname, const void *optval, uint32_t optlen,
                                       uint8_t sqe_flags, uint64_t user_data)
{
    sqe->opcode = URING_OP_URING_CMD;
    sqe->flags = sqe_flags;
    sqe->fd = fd;
    sqe->cmd_op = URING_SOCK_OP_SETSOCKOPT;
    sqe->level = (uint32_t)level;
    sqe->optname = (uint32_t)optname;
    sqe->user_data = user_data;
    sqe->optlen = optlen;
    sqe->optval = (uint64_t)(uintptr_t)optval;
}

static inline void eng_prep_close(struct K618UringSqe sqe[restrict static 1], int fd,
                                  uint8_t sqe_flags, uint64_t user_data)
{
    sqe->opcode = URING_OP_CLOSE;
    sqe->flags = sqe_flags;
    sqe->fd = fd;
    sqe->user_data = user_data;
}

/*
 * Submit failure finalization chain:
 *   Daemon mode: SEND(HANDSHAKE_CMD_DONE, status=positive_errno) -> LINK -> CLOSE(fd)
 *   Bench mode:  CLOSE(fd)
 */
static void submit_error_finalize(struct DaemonEngine eng[restrict static 1], uint32_t slot_idx,
                                  uint32_t positive_errno)
{
    struct HandshakeSlot *s = &eng->slots[slot_idx];
    s->err_code = positive_errno != 0 ? positive_errno : EIO;
    if (!s->is_bench_slot && eng->cfg.log_level >= 1 && s->state != SLOT_CANCELING &&
        s->state != SLOT_FINALIZING_ERR) {
        const char *peer = s->peername[0] != '\0' ? s->peername : "-";
        if (s->hs_res.error_detail != nullptr && s->hs_res.error_detail[0] != '\0') {
            fprintf(stderr, "[kettles] handshake fail: role=%s peer=%s err=%u (%s): %s\n",
                    role_name(s->role), peer, s->err_code, strerror((int)s->err_code),
                    s->hs_res.error_detail);
        } else {
            fprintf(stderr, "[kettles] handshake fail: role=%s peer=%s err=%u (%s)\n",
                    role_name(s->role), peer, s->err_code, strerror((int)s->err_code));
        }
        (void)fflush(stderr);
    }

    if (s->recv_inflight || s->send_inflight) {
        if (!s->cancel_inflight && s->sockfd >= 0) {
            (void)ensure_sq_space(&eng->ring, 1);
            struct K618UringSqe *sqe = uring_get_sqe(&eng->ring);
            if (sqe != nullptr) {
                uring_prep_cancel_fd(sqe, s->sockfd, URING_CANCEL_FD | URING_CANCEL_ALL, 0,
                                     pack_tag(TAG_HS_CANCEL, s->gen, slot_idx));
                s->cancel_inflight = true;
            }
        }
        s->state = SLOT_CANCELING;
        return;
    }

    s->state = SLOT_FINALIZING_ERR;
    if (s->tls_conn != nullptr) {
        eng->tls_ops->conn_destroy(s->tls_conn);
        s->tls_conn = nullptr;
    }

    if (s->sockfd < 0) {
        eng->stat_failed++;
        release_slot(eng, s);
        return;
    }

    if (!s->is_bench_slot) {
        s->done_nl_len = (uint32_t)genl_encode_done(sizeof(s->done_nl_buf), s->done_nl_buf,
                                                    eng->genl_fam.family_id, ++eng->nl_seq,
                                                    s->sockfd, s->err_code, 0, false);
        if (s->done_nl_len > 0U && ensure_sq_space(&eng->ring, 2) >= 0) {
            struct K618UringSqe *sqe_done = eng_get_sqe_fast(&eng->ring);
            struct K618UringSqe *sqe_close = eng_get_sqe_fast(&eng->ring);
            eng_prep_send(sqe_done, FIXED_NL_RPC, s->done_nl_buf, s->done_nl_len,
                          (uint32_t)MSG_NOSIGNAL, 0,
                          URING_SQE_FIXED_FILE | URING_SQE_IO_LINK | URING_SQE_CQE_SKIP_SUCCESS,
                          pack_tag(TAG_ERR_DONE, s->gen, slot_idx));
            eng_prep_close(sqe_close, s->sockfd, 0, pack_tag(TAG_ERR_CLOSE, s->gen, slot_idx));
            eng->wave_finals++;
            return;
        }
    }

    if (ensure_sq_space(&eng->ring, 1) >= 0) {
        struct K618UringSqe *sqe_close = eng_get_sqe_fast(&eng->ring);
        eng_prep_close(sqe_close, s->sockfd, 0, pack_tag(TAG_ERR_CLOSE, s->gen, slot_idx));
        eng->wave_finals++;
    } else {
        close(s->sockfd);
        eng->stat_failed++;
        release_slot(eng, s);
    }
}

/*
 * Submit our Linux 6.18 Single-Syscall Atomic kTLS Finalization Chain:
 *   [1. RECV(fd, MSG_TRUNC, drain_bytes)]         (zero-copy discard of peeked handshake bytes)
 *   [2. SEND(fd, tx_buf, tx_len, MSG_WAITALL)]    (final handshake flight, e.g. Client Finished)
 *    3. URING_CMD(SETSOCKOPT, TCP_ULP = "tls")
 *    4. URING_CMD(SETSOCKOPT, SOL_TLS, TLS_TX)
 *    5. URING_CMD(SETSOCKOPT, SOL_TLS, TLS_RX)
 *   [6. URING_CMD(SETSOCKOPT, SOL_TLS, TLS_RX_EXPECT_NO_PAD = 1)]
 *   [7. SEND(nl_rpc, HANDSHAKE_CMD_DONE status=0)] (daemon mode only)
 *   [8. CLOSE(fd)]                                 (daemon mode only; bench mode verifies kTLS!)
 */
static void submit_ok_finalize_chain(struct DaemonEngine eng[restrict static 1], uint32_t slot_idx,
                                     uint32_t drain_bytes)
{
    TracyCZoneN(zone, "submit_ok_finalize_chain", true);
    struct HandshakeSlot *s = &eng->slots[slot_idx];
    s->state = SLOT_FINALIZING_OK;

    /* Resolve non-zero REMOTE_AUTH key serial for NFSD mTLS / PSK */
    uint32_t remote_auth = 0;
    if (!s->is_bench_slot && s->hs_res.peer_authenticated) {
        if (s->hs_res.matched_psk_serial != 0) {
            remote_auth = s->hs_res.matched_psk_serial;
        } else if (s->role == TLS_ROLE_SERVER && s->hs_res.has_peer_cert_hash) {
            int32_t kser =
                keyring_add_peer_identity("kettles-peer-x509", s->hs_res.peer_cert_sha256,
                                          sizeof(s->hs_res.peer_cert_sha256), 300);
            remote_auth = kser > 0 ? (uint32_t)kser : 1U;
        }
    }

    bool has_final_send = s->tx_len > s->tx_sent;
    uint32_t chain_len = 3U; /* TCP_ULP + TLS_TX + TLS_RX */
    if (drain_bytes > 0U) {
        chain_len++;
    }
    if (has_final_send) {
        chain_len++;
    }
    if (eng->cfg.expect_no_pad) {
        chain_len++;
    }
    if (!s->is_bench_slot) {
        chain_len += 2U; /* SEND(DONE) + CLOSE(fd) */
        if (s->done_nl_len == 0U) {
            s->done_nl_len = (uint32_t)genl_encode_done(sizeof(s->done_nl_buf), s->done_nl_buf,
                                                        eng->genl_fam.family_id, ++eng->nl_seq,
                                                        s->sockfd, 0, remote_auth, false);
        }
        if (s->done_nl_len == 0U) {
            submit_error_finalize(eng, slot_idx, EIO);
            TracyCZoneEnd(zone);
            return;
        }
    }

    if (ensure_sq_space(&eng->ring, chain_len) < 0) {
        submit_error_finalize(eng, slot_idx, ENOMEM);
        TracyCZoneEnd(zone);
        return;
    }

    bool expect_no_pad = eng->cfg.expect_no_pad;
    bool is_bench = s->is_bench_slot;
    s->final_drain_len = drain_bytes;
    s->final_send_len = has_final_send ? (s->tx_len - s->tx_sent) : 0U;
    s->final_last_tag =
        !is_bench ? TAG_FINAL_CLOSE : (expect_no_pad ? TAG_FINAL_NOPAD : TAG_FINAL_RX);

    constexpr uint8_t link_skip = URING_SQE_IO_LINK | URING_SQE_CQE_SKIP_SUCCESS;

    if (drain_bytes > 0U) {
        struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
        eng_prep_recv(sqe, s->sockfd, s->rx_buf, drain_bytes, (uint32_t)(MSG_TRUNC | MSG_WAITALL),
                      0, link_skip, pack_tag(TAG_FINAL_DRAIN, s->gen, slot_idx));
    }

    if (has_final_send) {
        struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
        eng_prep_send(sqe, s->sockfd, s->tx_buf + s->tx_sent, s->final_send_len,
                      (uint32_t)(MSG_WAITALL | MSG_NOSIGNAL), 0, link_skip,
                      pack_tag(TAG_FINAL_SEND, s->gen, slot_idx));
        eng->wave_sends++;
    }

    {
        struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
        eng_prep_setsockopt(sqe, s->sockfd, K618_SOL_TCP, K618_TCP_ULP, g_ulp_tls_name, 4,
                            link_skip, pack_tag(TAG_FINAL_ULP, s->gen, slot_idx));
    }

    {
        struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
        eng_prep_setsockopt(sqe, s->sockfd, K618_SOL_TLS, KTLS_OPT_TX, &s->hs_res.tx_blob.u,
                            s->hs_res.tx_blob.len, link_skip,
                            pack_tag(TAG_FINAL_TX, s->gen, slot_idx));
    }

    {
        uint8_t rx_flags = (is_bench && !expect_no_pad) ? 0U : link_skip;
        struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
        eng_prep_setsockopt(sqe, s->sockfd, K618_SOL_TLS, KTLS_OPT_RX, &s->hs_res.rx_blob.u,
                            s->hs_res.rx_blob.len, rx_flags,
                            pack_tag(TAG_FINAL_RX, s->gen, slot_idx));
    }

    if (expect_no_pad) {
        uint8_t nopad_flags = is_bench ? 0U : link_skip;
        struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
        eng_prep_setsockopt(sqe, s->sockfd, K618_SOL_TLS, KTLS_OPT_RX_EXPECT_NO_PAD, &g_no_pad_one,
                            sizeof(g_no_pad_one), nopad_flags,
                            pack_tag(TAG_FINAL_NOPAD, s->gen, slot_idx));
    }

    if (!is_bench) {
        struct K618UringSqe *sqe_done = eng_get_sqe_fast(&eng->ring);
        eng_prep_send(sqe_done, FIXED_NL_RPC, s->done_nl_buf, s->done_nl_len,
                      (uint32_t)MSG_NOSIGNAL, 0, (uint8_t)(URING_SQE_FIXED_FILE | link_skip),
                      pack_tag(TAG_FINAL_DONE, s->gen, slot_idx));
        struct K618UringSqe *sqe_close = eng_get_sqe_fast(&eng->ring);
        eng_prep_close(sqe_close, s->sockfd, 0, pack_tag(TAG_FINAL_CLOSE, s->gen, slot_idx));
    }

    eng->wave_finals++;
    TracyCZoneEnd(zone);
}

/* ============================================================================
 * Handshake State Advancement (Direct CH + MSG_PEEK/MSG_TRUNC + Split-Record Exact Mode)
 * ============================================================================ */

static void arm_direct_recv(struct DaemonEngine eng[restrict static 1], uint32_t slot_idx)
{
    struct HandshakeSlot *s = &eng->slots[slot_idx];
    if (ensure_sq_space(&eng->ring, 1) < 0) {
        submit_error_finalize(eng, slot_idx, ENOMEM);
        return;
    }
    struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
    eng_prep_recv(sqe, s->sockfd, s->rx_buf, (uint32_t)HS_RX_BUF_CAP, 0, 0, 0,
                  pack_tag(TAG_HS_RECV_PEEK, s->gen, slot_idx));
    s->rx_mode = RX_MODE_DIRECT;
    s->rx_len = 0;
    s->rx_pos = 0;
    s->linked_drain_len = 0;
    s->linked_send = false;
    s->recv_inflight = true;
}

static void arm_peek_recv(struct DaemonEngine eng[restrict static 1], uint32_t slot_idx,
                          bool with_send, uint32_t drain_first, bool poll_first)
{
    struct HandshakeSlot *s = &eng->slots[slot_idx];
    uint16_t ioprio = poll_first ? URING_RECVSEND_POLL_FIRST : 0U;
    uint32_t need = 1U + (with_send ? 1U : 0U) + (drain_first > 0U ? 1U : 0U);

    if (ensure_sq_space(&eng->ring, need) < 0) {
        submit_error_finalize(eng, slot_idx, ENOMEM);
        return;
    }
    /* Order DRAIN before SEND to immediately open sk_rcvbuf window and simplify short-send retry */
    if (drain_first > 0U) {
        struct K618UringSqe *sqe_d = eng_get_sqe_fast(&eng->ring);
        eng_prep_recv(sqe_d, s->sockfd, s->rx_buf, drain_first, (uint32_t)(MSG_TRUNC | MSG_WAITALL),
                      0, URING_SQE_IO_LINK | URING_SQE_CQE_SKIP_SUCCESS,
                      pack_tag(TAG_HS_RECV_DRAIN, s->gen, slot_idx));
    }
    if (with_send) {
        struct K618UringSqe *sqe_s = eng_get_sqe_fast(&eng->ring);
        eng_prep_send(sqe_s, s->sockfd, s->tx_buf + s->tx_sent, s->tx_len - s->tx_sent,
                      (uint32_t)(MSG_WAITALL | MSG_NOSIGNAL), 0,
                      URING_SQE_IO_LINK | URING_SQE_CQE_SKIP_SUCCESS,
                      pack_tag(TAG_HS_SEND, s->gen, slot_idx));
        eng->wave_sends++;
    }
    struct K618UringSqe *sqe_p = eng_get_sqe_fast(&eng->ring);
    eng_prep_recv(sqe_p, s->sockfd, s->rx_buf, (uint32_t)HS_RX_BUF_CAP, MSG_PEEK, ioprio, 0,
                  pack_tag(TAG_HS_RECV_PEEK, s->gen, slot_idx));

    s->rx_mode = RX_MODE_PEEK;
    s->rx_len = 0;
    s->rx_pos = 0;
    s->linked_drain_len = drain_first;
    s->linked_send = with_send;
    s->recv_inflight = true;
}

static void arm_exact_recv(struct DaemonEngine eng[restrict static 1], uint32_t slot_idx,
                           bool with_send, uint32_t drain_first, uint32_t exact_bytes,
                           uint32_t buf_offset)
{
    struct HandshakeSlot *s = &eng->slots[slot_idx];
    if (buf_offset + exact_bytes > (uint32_t)HS_RX_BUF_CAP) {
        submit_error_finalize(eng, slot_idx, EMSGSIZE);
        return;
    }
    uint32_t need = 1U + (with_send ? 1U : 0U) + (drain_first > 0U ? 1U : 0U);
    if (ensure_sq_space(&eng->ring, need) < 0) {
        submit_error_finalize(eng, slot_idx, ENOMEM);
        return;
    }
    if (drain_first > 0U) {
        struct K618UringSqe *sqe_d = eng_get_sqe_fast(&eng->ring);
        eng_prep_recv(sqe_d, s->sockfd, s->rx_buf, drain_first, (uint32_t)(MSG_TRUNC | MSG_WAITALL),
                      0, URING_SQE_IO_LINK | URING_SQE_CQE_SKIP_SUCCESS,
                      pack_tag(TAG_HS_RECV_DRAIN, s->gen, slot_idx));
    }
    if (with_send) {
        struct K618UringSqe *sqe_s = eng_get_sqe_fast(&eng->ring);
        eng_prep_send(sqe_s, s->sockfd, s->tx_buf + s->tx_sent, s->tx_len - s->tx_sent,
                      (uint32_t)(MSG_WAITALL | MSG_NOSIGNAL), 0,
                      URING_SQE_IO_LINK | URING_SQE_CQE_SKIP_SUCCESS,
                      pack_tag(TAG_HS_SEND, s->gen, slot_idx));
        eng->wave_sends++;
    }
    struct K618UringSqe *sqe_r = eng_get_sqe_fast(&eng->ring);
    eng_prep_recv(sqe_r, s->sockfd, s->rx_buf + buf_offset, exact_bytes, MSG_WAITALL, 0, 0,
                  pack_tag(TAG_HS_RECV_EXACT, s->gen, slot_idx));

    s->rx_mode = RX_MODE_EXACT;
    s->exact_base_len = buf_offset;
    s->exact_req_len = exact_bytes;
    s->linked_drain_len = drain_first;
    s->linked_send = with_send;
    s->recv_inflight = true;
}

static void advance_handshake(struct DaemonEngine eng[restrict static 1], uint32_t slot_idx)
{
    struct HandshakeSlot *s = &eng->slots[slot_idx];
    if (s->state != SLOT_ACTIVE || s->tls_conn == nullptr) {
        return;
    }

    if (s->handshake_complete) {
        if (!s->send_inflight && !s->recv_inflight) {
            submit_ok_finalize_chain(eng, slot_idx, s->pending_drain);
        }
        return;
    }

    /*
     * Fast path: a TLS 1.3 server cannot advance before receiving ClientHello.
     * Use direct non-peek RECV for Flight 1 to save 1 MSG_TRUNC drain SQE per handshake.
     */
    if (!s->stepped && s->role == TLS_ROLE_SERVER && s->rx_len == 0U) {
        if (!s->recv_inflight) {
            arm_direct_recv(eng, slot_idx);
        }
        return;
    }

    /* Scan complete TLS record boundaries once; rx_buf/rx_len are invariant across steps. */
    uint32_t scan = s->rx_pos;
    bool invalid_hdr = false;
    while (s->rx_len - scan >= 5U) {
        const uint8_t *hdr = s->rx_buf + scan;
        uint8_t ctype = hdr[0];
        uint32_t rlen = ((uint32_t)hdr[3] << 8) | (uint32_t)hdr[4];
        if (__builtin_expect(ctype < 0x14U || ctype > 0x17U || rlen > (uint32_t)HS_MAX_RECORD_LEN,
                             0)) {
            invalid_hdr = true;
            break;
        }
        uint32_t rec_total = 5U + rlen;
        if (s->rx_len - scan < rec_total) {
            break;
        }
        scan += rec_total;
    }

    bool force_raw_step = false;
    for (;;) {
        bool run_raw = invalid_hdr && (scan == s->rx_pos || force_raw_step);
        bool should_step = !s->stepped || s->want_write || (scan > s->rx_pos) || run_raw;
        if (!should_step) {
            break;
        }

        uint32_t feed_len = run_raw ? s->rx_len : scan;
        bool was_stepped = s->stepped;
        s->stepped = true;
        s->want_write = false;
        force_raw_step = false;

        struct TlsBuffer rx = {
            .data = s->rx_buf,
            .len = feed_len,
            .pos = s->rx_pos,
            .cap = HS_RX_BUF_CAP,
        };
        struct TlsBuffer tx = {
            .data = s->tx_buf,
            .len = s->tx_len,
            .pos = 0,
            .cap = HS_TX_BUF_CAP,
        };

        enum TlsStepStatus st = eng->tls_ops->conn_step(s->tls_conn, &rx, &tx, &s->hs_res);
        uint32_t consumed = (uint32_t)(rx.pos - s->rx_pos);
        s->rx_pos = (uint32_t)rx.pos;
        s->tx_len = (uint32_t)tx.len;

        if (__builtin_expect(st == TLS_STEP_ERROR, 0)) {
            submit_error_finalize(eng, slot_idx, s->hs_res.positive_errno);
            return;
        }

        if (st == TLS_STEP_COMPLETE) {
            s->handshake_complete = true;
            s->pending_drain = (s->rx_mode == RX_MODE_PEEK) ? s->rx_pos : 0U;
            if (s->send_inflight || s->recv_inflight) {
                return;
            }
            submit_ok_finalize_chain(eng, slot_idx, s->pending_drain);
            return;
        }

        if (st == TLS_STEP_WANT_WRITE) {
            s->want_write = true;
            break;
        }

        if (run_raw) {
            if (consumed == 0U && s->tx_len == s->tx_sent) {
                submit_error_finalize(eng, slot_idx, EACCES);
                return;
            }
            break;
        }
        if (s->rx_pos < scan) {
            if (consumed > 0U) {
                continue;
            }
            if (was_stepped && s->tx_len == s->tx_sent) {
                submit_error_finalize(eng, slot_idx, EACCES);
                return;
            }
            break;
        }
        if (invalid_hdr) {
            force_raw_step = true;
            continue;
        }
        break;
    }

    bool has_tx = (s->tx_len > s->tx_sent) && !s->send_inflight && !s->linked_send;

    if (s->want_write || (has_tx && s->recv_inflight)) {
        if (has_tx) {
            if (ensure_sq_space(&eng->ring, 1) < 0) {
                submit_error_finalize(eng, slot_idx, ENOMEM);
                return;
            }
            struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
            eng_prep_send(sqe, s->sockfd, s->tx_buf + s->tx_sent, s->tx_len - s->tx_sent,
                          (uint32_t)(MSG_WAITALL | MSG_NOSIGNAL), 0, 0,
                          pack_tag(TAG_HS_SEND, s->gen, slot_idx));
            s->send_inflight = true;
            eng->wave_sends++;
        }
        return;
    }

    if (s->recv_inflight) {
        return;
    }

    if (__builtin_expect(s->rx_pos >= s->rx_len, 1)) {
        uint32_t drain = (s->rx_mode == RX_MODE_PEEK) ? s->rx_pos : 0U;
        arm_peek_recv(eng, slot_idx, has_tx, drain, has_tx);
        return;
    }

    /* Partial TLS record at s->rx_buf + s->rx_pos: drain peeked bytes & exact-read remainder */
    uint32_t rem = s->rx_len - s->rx_pos;
    uint32_t need_total = 5U;
    if (rem >= 5U) {
        const uint8_t *hdr = s->rx_buf + s->rx_pos;
        uint32_t rlen = ((uint32_t)hdr[3] << 8) | (uint32_t)hdr[4];
        if (__builtin_expect(rlen > (uint32_t)HS_MAX_RECORD_LEN, 0)) {
            submit_error_finalize(eng, slot_idx, EACCES);
            return;
        }
        need_total = 5U + rlen;
    }
    if (__builtin_expect(need_total <= rem, 0)) {
        submit_error_finalize(eng, slot_idx, EACCES);
        return;
    }

    uint32_t drain = (s->rx_mode == RX_MODE_PEEK) ? s->rx_len : 0U;
    if (s->rx_pos > 0U) {
        memmove(s->rx_buf, s->rx_buf + s->rx_pos, rem);
    }
    s->rx_len = rem;
    s->rx_pos = 0U;
    arm_exact_recv(eng, slot_idx, has_tx, drain, need_total - rem, rem);
}

/* ============================================================================
 * Starting a Handshake From Kernel HANDSHAKE_CMD_ACCEPT Reply
 * ============================================================================ */

static void start_accepted_handshake(struct DaemonEngine eng[restrict static 1],
                                     const struct GenlAcceptInfo acc[restrict static 1])
{
    eng->stat_accepted++;

    uint32_t slot_idx = 0;
    struct HandshakeSlot *s = acquire_free_slot(eng, &slot_idx);
    if (s == nullptr) {
        /* Pool saturated -> immediately return ENOMEM to kernel and close fd */
        uint8_t done_buf[128] = {};
        size_t dlen = genl_encode_done(sizeof(done_buf), done_buf, eng->genl_fam.family_id,
                                       ++eng->nl_seq, acc->sockfd, ENOMEM, 0, false);
        if (dlen > 0) {
            (void)send(eng->nl_rpc_fd, done_buf, dlen, MSG_DONTWAIT | MSG_NOSIGNAL);
        }
        close(acc->sockfd);
        eng->stat_failed++;
        return;
    }

    s->sockfd = acc->sockfd;
    s->role = (acc->msg_type == HS_MSG_TYPE_SERVERHELLO) ? TLS_ROLE_SERVER : TLS_ROLE_CLIENT;
    s->auth_mode = acc->auth_mode;
    if (acc->has_peername && acc->peername[0] != '\0') {
        size_t plen = strlen(acc->peername);
        if (plen >= sizeof(s->peername)) {
            plen = sizeof(s->peername) - 1U;
        }
        memcpy(s->peername, acc->peername, plen);
        s->peername[plen] = '\0';
    }
    if (eng->cfg.log_level >= 2) {
        fprintf(stderr, "[kettles] accept slot=%u fd=%d role=%u auth=%u peer='%s' cert=%d\n",
                slot_idx, s->sockfd, (unsigned)s->role, (unsigned)s->auth_mode,
                acc->has_peername ? acc->peername : "", (int)acc->has_cert);
        (void)fflush(stderr);
    }
    s->start_ns = mono_now_ns();
    uint32_t to_ms = acc->timeout_ms != 0 ? acc->timeout_ms : eng->cfg.default_timeout_ms;
    s->deadline_ns = s->start_ns + ((int64_t)to_ms * 1'000'000LL);

    /* Load optional keyring X.509 cert/privkey override (NFSv4 cert_serial / privkey_serial) */
    char cert_pem[16'384] = {};
    char key_pem[16'384] = {};
    size_t cert_pem_len = 0;
    size_t key_pem_len = 0;
    bool has_override_pem = false;

    if (acc->auth_mode == HS_AUTH_X509 && acc->has_cert &&
        (acc->cert_serial > 0 || acc->privkey_serial > 0)) {
        uint8_t raw[12'288] = {};
        size_t raw_len = 0;
        int rc_c = keyring_read(acc->cert_serial, sizeof(raw), raw, &raw_len);
        if (rc_c == 0) {
            rc_c = keyring_key_to_pem(raw_len, raw, "CERTIFICATE", sizeof(cert_pem), cert_pem,
                                      &cert_pem_len);
        }
        memset_explicit(raw, 0, sizeof(raw));

        int rc_k = -ENOKEY;
        if (rc_c == 0) {
            rc_k = keyring_read(acc->privkey_serial, sizeof(raw), raw, &raw_len);
            if (rc_k == 0) {
                rc_k = keyring_key_to_pem(raw_len, raw, "PRIVATE KEY", sizeof(key_pem), key_pem,
                                          &key_pem_len);
            }
            memset_explicit(raw, 0, sizeof(raw));
        }

        if (rc_c != 0 || rc_k != 0) {
            memset_explicit(key_pem, 0, sizeof(key_pem));
            submit_error_finalize(eng, slot_idx, ENOKEY);
            return;
        }
        has_override_pem = true;
    }

    /* Load optional external PSKs from Linux kernel keyring */
    struct TlsPskEntry psks[KETTLES_MAX_PSKS] = {};
    size_t num_psks = 0;
    if (acc->auth_mode == HS_AUTH_PSK) {
        for (uint32_t i = 0; i < acc->num_peerids && num_psks < KETTLES_MAX_PSKS; ++i) {
            int32_t kser = (int32_t)acc->peerids[i];
            char desc_buf[512] = {};
            const char *desc = nullptr;
            size_t sec_len = 0;
            if (keyring_describe(kser, sizeof(desc_buf), desc_buf, &desc) == 0 &&
                keyring_read(kser, sizeof(psks[num_psks].secret), psks[num_psks].secret,
                             &sec_len) == 0 &&
                sec_len > 0) {
                size_t dlen = strlen(desc);
                if (dlen > 0 && dlen <= KETTLES_MAX_PSK_ID) {
                    memcpy(psks[num_psks].identity, desc, dlen);
                    psks[num_psks].identity_len = (uint16_t)dlen;
                    psks[num_psks].secret_len = (uint16_t)sec_len;
                    psks[num_psks].key_serial = (uint32_t)kser;
                    psks[num_psks].hmac_alg =
                        (sec_len >= 48U) ? TLS13_HASH_SHA384 : TLS13_HASH_SHA256;
                    num_psks++;
                }
            }
        }
        if (num_psks == 0) {
            memset_explicit(psks, 0, sizeof(psks));
            submit_error_finalize(eng, slot_idx, ENOKEY);
            return;
        }
    }

    struct TlsHandshakeParams hp = {
        .role = s->role,
        .auth_mode = s->auth_mode,
        .peername = acc->has_peername ? acc->peername : nullptr,
        .override_cert_pem = has_override_pem ? cert_pem : nullptr,
        .override_cert_pem_len = cert_pem_len,
        .override_privkey_pem = has_override_pem ? key_pem : nullptr,
        .override_privkey_pem_len = key_pem_len,
        .psks = num_psks > 0 ? psks : nullptr,
        .num_psks = num_psks,
    };

    int rc = eng->tls_ops->conn_create(eng->tls_ctx, &hp, &s->tls_conn);
    memset_explicit(key_pem, 0, sizeof(key_pem));
    memset_explicit(psks, 0, sizeof(psks));
    if (rc != 0) {
        submit_error_finalize(eng, slot_idx, (uint32_t)(-rc));
        return;
    }
    s->slot_ctx = eng->tls_ctx;
    eng->tls_ctx_refs++;

    /* Kick off flight 1: client generates ClientHello; server arms PEEK for ClientHello */
    advance_handshake(eng, slot_idx);
}

/* ============================================================================
 * Daemon CQE Dispatch & Netlink Multishot Plumbing
 * ============================================================================ */

static void arm_nl_multishots(struct DaemonEngine eng[restrict static 1], bool arm_mcast,
                              bool arm_rpc)
{
    uint32_t need = (arm_mcast ? 1U : 0U) + (arm_rpc ? 1U : 0U);
    if (need == 0) {
        return;
    }
    (void)ensure_sq_space(&eng->ring, need);
    if (arm_mcast) {
        struct K618UringSqe *sqe = uring_get_sqe(&eng->ring);
        uring_prep_recv_mshot(sqe, FIXED_NL_MCAST, NL_PBUF_BGID, 0, URING_RECVSEND_POLL_FIRST,
                              URING_SQE_FIXED_FILE, pack_tag(TAG_NL_READY, 0, 0));
    }
    if (arm_rpc) {
        struct K618UringSqe *sqe = uring_get_sqe(&eng->ring);
        uring_prep_recv_mshot(sqe, FIXED_NL_RPC, NL_PBUF_BGID, 0, URING_RECVSEND_POLL_FIRST,
                              URING_SQE_FIXED_FILE, pack_tag(TAG_NL_RPC_RECV, 0, 0));
    }
}

static void submit_nl_accept(struct DaemonEngine eng[restrict static 1])
{
    if (ensure_sq_space(&eng->ring, 1) < 0) {
        return;
    }
    eng->accept_req_len = (uint32_t)genl_encode_accept(
        sizeof(eng->accept_req_buf), eng->accept_req_buf, eng->genl_fam.family_id, ++eng->nl_seq);
    struct K618UringSqe *sqe = uring_get_sqe(&eng->ring);
    if (sqe != nullptr && eng->accept_req_len > 0) {
        uring_prep_send(sqe, FIXED_NL_RPC, eng->accept_req_buf, eng->accept_req_len, 0, 0,
                        URING_SQE_FIXED_FILE | URING_SQE_CQE_SKIP_SUCCESS,
                        pack_tag(TAG_NL_ACCEPT_SEND, 0, 0));
        eng->accept_inflight++;
    }
}

static void arm_signalfd_read(struct DaemonEngine eng[restrict static 1],
                              struct signalfd_siginfo sig_buf[restrict static 1])
{
    (void)ensure_sq_space(&eng->ring, 1);
    struct K618UringSqe *sqe = uring_get_sqe(&eng->ring);
    if (sqe != nullptr) {
        sqe->opcode = URING_OP_READ;
        sqe->flags = URING_SQE_FIXED_FILE;
        sqe->fd = FIXED_SIGNALFD;
        sqe->addr = (uint64_t)(uintptr_t)sig_buf;
        sqe->len = sizeof(*sig_buf);
        sqe->user_data = pack_tag(TAG_SIGNALFD, 0, 0);
    }
}

static void handle_slot_cqe(struct DaemonEngine eng[restrict static 1],
                            const struct K618UringCqe cqe[restrict static 1],
                            uint64_t *bench_latencies_ns, uint32_t *bench_done_count,
                            int *bench_ready_fds)
{
    enum UringTagKind kind = tag_kind(cqe->user_data);
    uint32_t slot_idx = tag_slot(cqe->user_data);
    uint32_t gen = tag_gen(cqe->user_data);

    if (__builtin_expect(slot_idx >= eng->max_slots, 0)) {
        return;
    }
    struct HandshakeSlot *s = &eng->slots[slot_idx];
    if (__builtin_expect(s->gen != gen || s->state == SLOT_FREE, 0)) {
        return;
    }

    switch (kind) {
    case TAG_HS_RECV_PEEK:
        s->recv_inflight = false;
        s->linked_drain_len = 0;
        if (s->linked_send) {
            s->linked_send = false;
            s->tx_len = 0;
            s->tx_sent = 0;
        }
        if (__builtin_expect(s->state != SLOT_ACTIVE || cqe->res <= 0, 0)) {
            if (s->state == SLOT_CANCELING) {
                if (!s->send_inflight && !s->cancel_inflight) {
                    submit_error_finalize(eng, slot_idx, s->err_code);
                }
                return;
            }
            if (s->state == SLOT_ACTIVE) {
                submit_error_finalize(eng, slot_idx, cqe->res == 0 ? EACCES : EIO);
            }
            return;
        }
        s->rx_len = (uint32_t)cqe->res;
        s->rx_pos = 0;
        advance_handshake(eng, slot_idx);
        return;

    case TAG_FINAL_DRAIN:
    case TAG_FINAL_SEND:
    case TAG_FINAL_ULP:
    case TAG_FINAL_TX:
    case TAG_FINAL_RX:
    case TAG_FINAL_NOPAD:
    case TAG_FINAL_DONE:
    case TAG_FINAL_CLOSE:
        if (__builtin_expect(s->state != SLOT_FINALIZING_OK, 0)) {
            return;
        }
        if (__builtin_expect(kind != s->final_last_tag || cqe->res < 0, 0)) {
            if (cqe->res < 0) {
                if (eng->cfg.log_level >= 2) {
                    fprintf(stderr, "[kettles] final chain fail slot=%u kind=%u res=%d (%s)\n",
                            slot_idx, (unsigned)kind, cqe->res, strerror(-cqe->res));
                    (void)fflush(stderr);
                }
                s->gen++;
                submit_error_finalize(eng, slot_idx, (uint32_t)(-cqe->res));
                return;
            }
            if (kind == TAG_FINAL_DRAIN && (uint32_t)cqe->res < s->final_drain_len) {
                if (cqe->res == 0) {
                    s->gen++;
                    submit_error_finalize(eng, slot_idx, EACCES);
                    return;
                }
                uint32_t rem_drain = s->final_drain_len - (uint32_t)cqe->res;
                s->gen++;
                submit_ok_finalize_chain(eng, slot_idx, rem_drain);
                return;
            }
            if (kind == TAG_FINAL_SEND && (uint32_t)cqe->res < s->final_send_len) {
                if (cqe->res == 0) {
                    s->gen++;
                    submit_error_finalize(eng, slot_idx, EIO);
                    return;
                }
                s->tx_sent += (uint32_t)cqe->res;
                s->gen++;
                submit_ok_finalize_chain(eng, slot_idx, 0U);
                return;
            }
            return;
        }
        eng->stat_succeeded++;
        if (s->is_bench_slot) {
            if (bench_ready_fds != nullptr) {
                bench_ready_fds[s->bench_pair_idx] = s->sockfd;
                if (bench_ready_fds[s->bench_pair_idx ^ 1U] >= 0 && bench_latencies_ns != nullptr &&
                    bench_done_count != nullptr) {
                    int64_t dt = mono_now_ns() - s->start_ns;
                    bench_latencies_ns[*bench_done_count] = dt > 0 ? (uint64_t)dt : 0ULL;
                    (*bench_done_count)++;
                }
            }
            s->sockfd = -1;
            release_slot(eng, s);
        } else {
            if (eng->cfg.log_level >= 1) {
                const char *peer = s->peername[0] != '\0' ? s->peername : "-";
                const char *grp = s->hs_res.kex_group != nullptr ? s->hs_res.kex_group : "-";
                fprintf(stderr,
                        "[kettles] handshake ok: role=%s peer=%s auth=%s cipher=%s group=%s\n",
                        role_name(s->role), peer, handshake_auth_name(s),
                        cipher_suite_name(s->hs_res.cipher_suite), grp);
                (void)fflush(stderr);
            }
            s->sockfd = -1;
            release_slot(eng, s);
        }
        return;

    case TAG_HS_SEND:
        if (s->send_inflight) {
            s->send_inflight = false;
            if (s->state == SLOT_CANCELING) {
                if (!s->recv_inflight && !s->cancel_inflight) {
                    submit_error_finalize(eng, slot_idx, s->err_code);
                }
                return;
            }
            if (cqe->res <= 0) {
                submit_error_finalize(eng, slot_idx, EIO);
                return;
            }
            s->tx_sent += (uint32_t)cqe->res;
            if (s->tx_sent < s->tx_len) {
                if (ensure_sq_space(&eng->ring, 1) < 0) {
                    submit_error_finalize(eng, slot_idx, ENOMEM);
                    return;
                }
                struct K618UringSqe *sqe = eng_get_sqe_fast(&eng->ring);
                eng_prep_send(sqe, s->sockfd, s->tx_buf + s->tx_sent, s->tx_len - s->tx_sent,
                              (uint32_t)(MSG_WAITALL | MSG_NOSIGNAL), 0, 0,
                              pack_tag(TAG_HS_SEND, s->gen, slot_idx));
                s->send_inflight = true;
                eng->wave_sends++;
                return;
            }
            s->tx_len = 0;
            s->tx_sent = 0;
            advance_handshake(eng, slot_idx);
            return;
        }
        if (s->linked_send) {
            s->linked_send = false;
            s->linked_drain_len = 0;
            if (s->state == SLOT_CANCELING) {
                return;
            }
            /* Linked RECV was canceled by io_fail_links; bump gen to discard its -ECANCELED CQE */
            s->recv_inflight = false;
            s->gen++;
            if (cqe->res <= 0) {
                submit_error_finalize(eng, slot_idx, EIO);
                return;
            }
            s->tx_sent += (uint32_t)cqe->res;
            bool more_tx = s->tx_sent < s->tx_len;
            if (!more_tx) {
                s->tx_len = 0;
                s->tx_sent = 0;
            }
            if (s->rx_mode == RX_MODE_EXACT) {
                arm_exact_recv(eng, slot_idx, more_tx, 0U, s->exact_req_len, s->exact_base_len);
            } else {
                arm_peek_recv(eng, slot_idx, more_tx, 0U, more_tx);
            }
            return;
        }
        return;

    case TAG_HS_RECV_DRAIN:
        if (s->state == SLOT_CANCELING) {
            return;
        }
        if (s->state == SLOT_ACTIVE) {
            bool had_send = s->linked_send;
            uint32_t prev_drain = s->linked_drain_len;
            s->linked_send = false;
            s->linked_drain_len = 0;
            s->recv_inflight = false;
            s->gen++;
            if (cqe->res <= 0 || (uint32_t)cqe->res >= prev_drain) {
                submit_error_finalize(eng, slot_idx, EIO);
                return;
            }
            uint32_t rem_drain = prev_drain - (uint32_t)cqe->res;
            if (s->rx_mode == RX_MODE_EXACT) {
                arm_exact_recv(eng, slot_idx, had_send, rem_drain, s->exact_req_len,
                               s->exact_base_len);
            } else {
                arm_peek_recv(eng, slot_idx, had_send, rem_drain, had_send);
            }
        }
        return;

    case TAG_HS_RECV_EXACT:
        s->recv_inflight = false;
        s->linked_drain_len = 0;
        if (s->linked_send) {
            s->linked_send = false;
            s->tx_len = 0;
            s->tx_sent = 0;
        }
        if (s->state == SLOT_CANCELING) {
            if (!s->send_inflight && !s->cancel_inflight) {
                submit_error_finalize(eng, slot_idx, s->err_code);
            }
            return;
        }
        if (cqe->res <= 0) {
            submit_error_finalize(eng, slot_idx, cqe->res == 0 ? EACCES : EIO);
            return;
        }
        s->rx_len = s->exact_base_len + (uint32_t)cqe->res;
        s->rx_pos = 0;
        advance_handshake(eng, slot_idx);
        return;

    case TAG_HS_CANCEL:
        s->cancel_inflight = false;
        if (s->state == SLOT_CANCELING && !s->recv_inflight && !s->send_inflight) {
            submit_error_finalize(eng, slot_idx, s->err_code);
        }
        return;

    case TAG_ERR_DONE:
        if (cqe->res < 0 && s->sockfd >= 0) {
            close(s->sockfd);
            s->sockfd = -1;
        }
        eng->stat_failed++;
        release_slot(eng, s);
        return;

    case TAG_ERR_CLOSE:
        s->sockfd = -1;
        eng->stat_failed++;
        release_slot(eng, s);
        return;

    default:
        return;
    }
}

static int bench_drain_active_slots(struct DaemonEngine eng[restrict static 1],
                                    struct KettlesBenchReport out[restrict static 1],
                                    uint64_t *latencies, uint32_t *done_pairs, int *pair_fds_all)
{
    struct Uring *ring = &eng->ring;
    const uint32_t mask = ring->cq_mask;
    eng->defer_conn_destroy = true;
    int rc = 0;

    while (eng->active_slots > 0U) {
        uint32_t expected = eng->wave_finals + eng->wave_sends;
        if (expected == 0U) {
            expected = 1U;
        }
        if (expected > eng->active_slots) {
            expected = eng->active_slots;
        }
        eng->wave_sends = 0;
        eng->wave_finals = 0;

        int eret = uring_submit_and_wait(ring, expected, 5'000'000'000LL, 50U);
        if (eret < 0 && eret != -EINTR && eret != -ETIME) {
            rc = eret;
            break;
        }

        uint32_t tail = atomic_load_explicit(ring->cq_tail, memory_order_acquire);
        uint32_t head = ring->cq_head_cached;
        uint32_t avail = tail - head;
        if (avail == 0U) {
            if (eret == -ETIME) {
                rc = -ETIME;
                break;
            }
            continue;
        }

        for (uint32_t i = 0; i < avail; ++i) {
            struct K618UringCqe cqe = ring->cqes[(head + i) & mask];
            if (__builtin_expect(out->cipher_suite == TLS13_CS_UNKNOWN, 0)) {
                uint32_t idx = tag_slot(cqe.user_data);
                if (idx < eng->max_slots &&
                    eng->slots[idx].hs_res.cipher_suite != TLS13_CS_UNKNOWN) {
                    out->cipher_suite = eng->slots[idx].hs_res.cipher_suite;
                }
            }
            handle_slot_cqe(eng, &cqe, latencies, done_pairs, pair_fds_all);
        }

        head += avail;
        ring->cq_head_cached = head;
        atomic_store_explicit(ring->cq_head, head, memory_order_release);
        ring->stat_cqes_reaped += avail;
    }

    eng->defer_conn_destroy = false;
    for (uint32_t i = 0; i < eng->deferred_count; ++i) {
        eng->tls_ops->conn_destroy(eng->deferred_conns[i]);
    }
    eng->deferred_count = 0;
    return rc;
}

static void check_slot_timeouts(struct DaemonEngine eng[restrict static 1], int64_t now_ns,
                                int64_t next_timeout_ns[restrict static 1])
{
    int64_t nearest = -1;
    for (uint32_t i = 0; i < eng->max_slots; ++i) {
        struct HandshakeSlot *s = &eng->slots[i];
        if (s->state != SLOT_ACTIVE) {
            continue;
        }
        if (now_ns >= s->deadline_ns) {
            eng->stat_timeouts++;
            submit_error_finalize(eng, i, ETIMEDOUT);
            continue;
        }
        int64_t rem = s->deadline_ns - now_ns;
        if (nearest < 0 || rem < nearest) {
            nearest = rem;
        }
    }
    *next_timeout_ns = nearest;
}

/* ============================================================================
 * Production Daemon Entrypoint (Linux 6.18 net/handshake)
 * ============================================================================ */

int kettles_run_daemon(const struct KettlesConfig cfg[restrict static 1])
{
    struct DaemonEngine eng = {
        .cfg = *cfg,
        .tls_ops = kettles_tls_backend_ops(),
        .nl_mcast_fd = -1,
        .nl_rpc_fd = -1,
        .sig_fd = -1,
    };

    /* Best-effort link .nfs / .nfsd keyrings into process keyring if present */
    (void)keyring_link_named(".nfs");
    (void)keyring_link_named(".nfsd");

    /* Verify Linux 6.18 io_uring capabilities via blind IORING_REGISTER_QUERY */
    struct UringCapabilities caps = {};
    int rc = uring_query_capabilities(&caps);
    if (rc < 0 && cfg->log_level >= 1) {
        fprintf(stderr, "[kettles] note: IORING_REGISTER_QUERY returned %d (continuing)\n", rc);
    }

    struct TlsBackendConfig tcfg = {};
    kettles_config_to_tls_cfg(cfg, &tcfg);
    rc = eng.tls_ops->ctx_create(&tcfg, &eng.tls_ctx);
    if (rc != 0) {
        fprintf(stderr, "[kettles] failed to init TLS backend '%s': %s\n", eng.tls_ops->name,
                strerror(-rc));
        return rc;
    }

    rc = genl_resolve_handshake_family(&eng.genl_fam);
    if (rc != 0) {
        fprintf(stderr, "[kettles] failed to resolve netlink 'handshake' family: %s\n",
                strerror(-rc));
        eng.tls_ops->ctx_destroy(eng.tls_ctx);
        return rc;
    }

    /* Declare all variables before any goto label (-Wjump-misses-init) */
    sigset_t mask = {};
    uint32_t sq_entries = 1024;
    uint32_t cq_entries = 4096;
    struct signalfd_siginfo sig_buf = {};

    eng.nl_mcast_fd = genl_open_socket(eng.genl_fam.tlshd_mcgrp_id);
    eng.nl_rpc_fd = genl_open_socket(0);
    if (eng.nl_mcast_fd < 0 || eng.nl_rpc_fd < 0) {
        rc = eng.nl_mcast_fd < 0 ? eng.nl_mcast_fd : eng.nl_rpc_fd;
        fprintf(stderr, "[kettles] failed to open netlink sockets: %s\n", strerror(-rc));
        goto out_cleanup;
    }

    sigemptyset(&mask);
    sigaddset(&mask, SIGINT);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGHUP);
    if (sigprocmask(SIG_BLOCK, &mask, nullptr) != 0) {
        rc = -errno;
        goto out_cleanup;
    }
    eng.sig_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    if (eng.sig_fd < 0) {
        rc = -errno;
        goto out_cleanup;
    }

    /* Size SQ/CQ generously for bursts of 8-SQE finalization chains */
    rc = uring_init(&eng.ring, sq_entries, cq_entries, FIXED_SLOT_COUNT);
    if (rc != 0) {
        fprintf(stderr, "[kettles] uring_init failed: %s\n", strerror(-rc));
        goto out_cleanup;
    }

    rc = uring_register_fixed_fd(&eng.ring, FIXED_NL_MCAST, eng.nl_mcast_fd);
    if (rc == 0) {
        rc = uring_register_fixed_fd(&eng.ring, FIXED_NL_RPC, eng.nl_rpc_fd);
    }
    if (rc == 0) {
        rc = uring_register_fixed_fd(&eng.ring, FIXED_SIGNALFD, eng.sig_fd);
    }
    if (rc != 0) {
        fprintf(stderr, "[kettles] fixed fd registration failed: %s\n", strerror(-rc));
        goto out_cleanup;
    }

    /* Provided buffer ring with Linux 6.18 IOU_PBUF_RING_INC + min_left = 4096 */
    rc = uring_pbuf_init(&eng.ring, &eng.nl_pbuf, NL_PBUF_BGID, NL_PBUF_COUNT, NL_PBUF_SIZE, true,
                         NL_PBUF_MIN_LEFT);
    if (rc != 0) {
        fprintf(stderr, "[kettles] pbuf ring init failed: %s\n", strerror(-rc));
        goto out_cleanup;
    }

    rc = alloc_slot_pool(&eng, cfg->max_conns);
    if (rc != 0) {
        goto out_cleanup;
    }

    arm_nl_multishots(&eng, true, true);
    arm_signalfd_read(&eng, &sig_buf);
    /* Drain any handshake requests that were already queued before daemon started */
    submit_nl_accept(&eng);

    if (cfg->log_level >= 1) {
        fprintf(stderr,
                "[kettles] ready: backend=%s family_id=%u mcgrp=%u max_conns=%u expect_no_pad=%d\n",
                eng.tls_ops->name, eng.genl_fam.family_id, eng.genl_fam.tlshd_mcgrp_id,
                eng.max_slots, (int)eng.cfg.expect_no_pad);
        (void)fflush(stderr);
    }

    rc = 0;
    while (!eng.stop_requested) {
        int64_t next_timeout_ns = -1;
        if (eng.active_slots > 0) {
            check_slot_timeouts(&eng, mono_now_ns(), &next_timeout_ns);
        }

        uint32_t min_wait = (eng.active_slots > 1) ? eng.cfg.min_wait_usec : 0U;
        uint32_t min_complete = 1U;
        if (min_wait > 0U && eng.active_slots > 1U) {
            uint32_t expected = eng.wave_finals + eng.wave_sends;
            min_complete = expected > 1U ? expected : 2U;
            if (min_complete > eng.active_slots) {
                min_complete = eng.active_slots;
            }
        }
        eng.wave_sends = 0;
        eng.wave_finals = 0;

        int eret = uring_submit_and_wait(&eng.ring, min_complete, next_timeout_ns, min_wait);
        if (eret < 0 && eret != -EINTR && eret != -ETIME) {
            fprintf(stderr, "[kettles] io_uring_enter error: %s\n", strerror(-eret));
            rc = eret;
            break;
        }

        /* Zero-copy CQ ring drain + deferred conn_destroy after active CQE burst */
        uint32_t cq_tail = atomic_load_explicit(eng.ring.cq_tail, memory_order_acquire);
        uint32_t cq_head = eng.ring.cq_head_cached;
        uint32_t avail = cq_tail - cq_head;
        uint32_t cq_mask = eng.ring.cq_mask;
        bool pbuf_dirty = false;
        eng.defer_conn_destroy = true;
        for (uint32_t i = 0; i < avail; ++i) {
            struct K618UringCqe cqe_val = eng.ring.cqes[(cq_head + i) & cq_mask];
            const struct K618UringCqe *cqe = &cqe_val;
            enum UringTagKind kind = tag_kind(cqe->user_data);

            if (kind == TAG_SIGNALFD) {
                if (cqe->res == (int32_t)sizeof(sig_buf)) {
                    if (sig_buf.ssi_signo == SIGHUP) {
                        eng.reload_requested = true;
                    } else {
                        eng.stop_requested = true;
                    }
                }
                if (!eng.stop_requested) {
                    arm_signalfd_read(&eng, &sig_buf);
                }
                continue;
            }

            if (kind == TAG_NL_READY) {
                if (cqe->res > 0 && (cqe->flags & URING_CQE_F_BUFFER) != 0) {
                    const uint8_t *ptr = nullptr;
                    uint16_t bid = 0;
                    uring_pbuf_cqe_slice(&eng.nl_pbuf, cqe, &ptr, &bid);
                    size_t nl_rem = (size_t)cqe->res;
                    size_t nl_off = 0U;
                    while (nl_rem >= sizeof(struct nlmsghdr)) {
                        struct nlmsghdr nlh = {};
                        memcpy(&nlh, ptr + nl_off, sizeof(nlh));
                        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) || nlh.nlmsg_len > nl_rem) {
                            break;
                        }
                        struct GenlParsedMsg msg = {};
                        if (genl_parse_message(nlh.nlmsg_len, ptr + nl_off, eng.genl_fam.family_id,
                                               &msg) == 0 &&
                            msg.kind == GENL_MSG_READY &&
                            msg.ready_handler_class == HS_HANDLER_CLASS_TLSHD) {
                            submit_nl_accept(&eng);
                        }
                        size_t step = ((size_t)nlh.nlmsg_len + 3U) & ~((size_t)3U);
                        if (step == 0U || step >= nl_rem) {
                            break;
                        }
                        nl_off += step;
                        nl_rem -= step;
                    }
                    uring_pbuf_finish_cqe(&eng.nl_pbuf, cqe, bid);
                    pbuf_dirty = true;
                }
                if ((cqe->flags & URING_CQE_F_MORE) == 0 && !eng.stop_requested) {
                    arm_nl_multishots(&eng, true, false);
                }
                continue;
            }

            if (kind == TAG_NL_RPC_RECV) {
                if (cqe->res > 0 && (cqe->flags & URING_CQE_F_BUFFER) != 0) {
                    const uint8_t *ptr = nullptr;
                    uint16_t bid = 0;
                    uring_pbuf_cqe_slice(&eng.nl_pbuf, cqe, &ptr, &bid);
                    size_t nl_rem = (size_t)cqe->res;
                    size_t nl_off = 0U;
                    while (nl_rem >= sizeof(struct nlmsghdr)) {
                        struct nlmsghdr nlh = {};
                        memcpy(&nlh, ptr + nl_off, sizeof(nlh));
                        if (nlh.nlmsg_len < sizeof(struct nlmsghdr) || nlh.nlmsg_len > nl_rem) {
                            break;
                        }
                        struct GenlParsedMsg msg = {};
                        if (genl_parse_message(nlh.nlmsg_len, ptr + nl_off, eng.genl_fam.family_id,
                                               &msg) == 0) {
                            if (msg.kind == GENL_MSG_ACCEPT_REPLY) {
                                if (eng.accept_inflight > 0) {
                                    eng.accept_inflight--;
                                }
                                start_accepted_handshake(&eng, &msg.accept);
                                /* Drain any further queued kernel requests immediately */
                                submit_nl_accept(&eng);
                            } else if (msg.kind == GENL_MSG_ERROR) {
                                if (msg.error == -EAGAIN && eng.accept_inflight > 0) {
                                    eng.accept_inflight--;
                                } else if (msg.error != 0 && eng.cfg.log_level >= 2) {
                                    fprintf(stderr, "[kettles] netlink error seq=%u err=%d (%s)\n",
                                            msg.seq, msg.error, strerror(-msg.error));
                                }
                            }
                        }
                        size_t step = ((size_t)nlh.nlmsg_len + 3U) & ~((size_t)3U);
                        if (step == 0U || step >= nl_rem) {
                            break;
                        }
                        nl_off += step;
                        nl_rem -= step;
                    }
                    uring_pbuf_finish_cqe(&eng.nl_pbuf, cqe, bid);
                    pbuf_dirty = true;
                }
                if ((cqe->flags & URING_CQE_F_MORE) == 0 && !eng.stop_requested) {
                    arm_nl_multishots(&eng, false, true);
                }
                continue;
            }

            if (kind == TAG_NL_ACCEPT_SEND) {
                if (eng.accept_inflight > 0) {
                    eng.accept_inflight--;
                }
                continue;
            }

            handle_slot_cqe(&eng, cqe, nullptr, nullptr, nullptr);
        }

        if (avail > 0U) {
            cq_head += avail;
            eng.ring.cq_head_cached = cq_head;
            atomic_store_explicit(eng.ring.cq_head, cq_head, memory_order_release);
            eng.ring.stat_cqes_reaped += avail;
        }

        eng.defer_conn_destroy = false;
        for (uint32_t i = 0; i < eng.deferred_count; ++i) {
            eng.tls_ops->conn_destroy(eng.deferred_conns[i]);
        }
        eng.deferred_count = 0;
        reap_retired_ctxs(&eng);

        if (pbuf_dirty) {
            uring_pbuf_commit(&eng.nl_pbuf);
        }

        if (eng.reload_requested) {
            eng.reload_requested = false;
            if (eng.cfg.config_path[0] == '\0') {
                if (eng.cfg.log_level >= 1) {
                    fprintf(stderr, "[kettles] config reload ignored: no config file\n");
                    (void)fflush(stderr);
                }
            } else {
                struct KettlesConfig new_cfg = {};
                kettles_config_init_defaults(&new_cfg);
                memcpy(new_cfg.config_path, eng.cfg.config_path, sizeof(new_cfg.config_path));
                new_cfg.mode = eng.cfg.mode;
                new_cfg.reactor = eng.cfg.reactor;

                int rrc = kettles_config_load_file(eng.cfg.config_path, &new_cfg);
                new_cfg.max_conns = eng.max_slots;
                struct TlsBackendCtx *new_ctx = nullptr;
                if (rrc == 0) {
                    struct TlsBackendConfig new_tcfg = {};
                    kettles_config_to_tls_cfg(&new_cfg, &new_tcfg);
                    rrc = eng.tls_ops->ctx_create(&new_tcfg, &new_ctx);
                }
                if (rrc == 0) {
                    rrc = retire_current_ctx(&eng);
                    if (rrc != 0) {
                        eng.tls_ops->ctx_destroy(new_ctx);
                    } else {
                        eng.tls_ctx = new_ctx;
                        eng.tls_ctx_refs = 0U;
                        eng.cfg = new_cfg;
                        if (eng.cfg.log_level >= 1) {
                            fprintf(stderr, "[kettles] config reloaded: %s\n", eng.cfg.config_path);
                            (void)fflush(stderr);
                        }
                    }
                }
                if (rrc != 0 && eng.cfg.log_level >= 1) {
                    fprintf(stderr, "[kettles] config reload failed (%s): %s\n",
                            eng.cfg.config_path, strerror(-rrc));
                    (void)fflush(stderr);
                }
            }
        }
    }

    if (eng.cfg.log_level >= 1) {
        fprintf(stderr,
                "[kettles] shutdown: accepted=%lu ok=%lu fail=%lu timeout=%lu enters=%lu sqes=%lu "
                "cqes=%lu\n",
                eng.stat_accepted, eng.stat_succeeded, eng.stat_failed, eng.stat_timeouts,
                eng.ring.stat_enters, eng.ring.stat_sqes_submitted, eng.ring.stat_cqes_reaped);
        (void)fflush(stderr);
    }

out_cleanup:
    free_slot_pool(&eng);
    destroy_all_retired_ctxs(&eng);
    uring_pbuf_destroy(&eng.ring, &eng.nl_pbuf);
    uring_destroy(&eng.ring);
    if (eng.sig_fd >= 0) {
        close(eng.sig_fd);
    }
    if (eng.nl_rpc_fd >= 0) {
        close(eng.nl_rpc_fd);
    }
    if (eng.nl_mcast_fd >= 0) {
        close(eng.nl_mcast_fd);
    }
    if (eng.tls_ctx != nullptr) {
        eng.tls_ops->ctx_destroy(eng.tls_ctx);
    }
    return rc;
}

/* ============================================================================
 * Shared Telemetry & Memory Helpers
 * ============================================================================ */

void kettles_read_proc_mem_kb(uint64_t rss_kb[restrict static 1],
                              uint64_t hwm_kb[restrict static 1])
{
    *rss_kb = 0;
    *hwm_kb = 0;
    FILE *fp = fopen("/proc/self/status", "r");
    if (fp == nullptr) {
        return;
    }
    char line[256] = {};
    while (fgets(line, (int)sizeof(line), fp) != nullptr) {
        if (strncmp(line, "VmRSS:", 6) == 0) {
            *rss_kb = strtoull(line + 6, nullptr, 10);
        } else if (strncmp(line, "VmHWM:", 6) == 0) {
            *hwm_kb = strtoull(line + 6, nullptr, 10);
        }
    }
    (void)fclose(fp);
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t va = *(const uint64_t *)a;
    uint64_t vb = *(const uint64_t *)b;
    return (va > vb) - (va < vb);
}

void kettles_compute_latency_stats(size_t n, uint64_t *restrict samples_ns,
                                   struct KettlesBenchReport out[restrict static 1])
{
    if (n == 0) {
        return;
    }
    qsort(samples_ns, n, sizeof(uint64_t), cmp_u64);
    uint64_t sum = 0;
    for (size_t i = 0; i < n; ++i) {
        sum += samples_ns[i];
    }
    size_t i50 = (n - 1U) * 50U / 100U;
    size_t i95 = (n - 1U) * 95U / 100U;
    size_t i99 = (n - 1U) * 99U / 100U;
    size_t i999 = (n - 1U) * 999U / 1000U;

    out->mean_us = ((double)sum / (double)n) / 1000.0;
    out->p50_us = (double)samples_ns[i50] / 1000.0;
    out->p95_us = (double)samples_ns[i95] / 1000.0;
    out->p99_us = (double)samples_ns[i99] / 1000.0;
    out->p999_us = (double)samples_ns[i999] / 1000.0;
}

/* ============================================================================
 * Loopback TCP Pair Helper & kTLS Data-Path Verification (For Benchmarks)
 * ============================================================================ */

[[nodiscard]] static int create_loopback_listener(uint16_t out_port[restrict static 1])
{
    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        return -errno;
    }
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)},
        .sin_port = 0,
    };
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 256) != 0) {
        int err = -errno;
        close(lfd);
        return err;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(lfd, (struct sockaddr *)&addr, &alen) != 0) {
        int err = -errno;
        close(lfd);
        return err;
    }
    *out_port = ntohs(addr.sin_port);
    return lfd;
}

[[nodiscard]] static int create_tcp_pair(int lfd, uint16_t port, int out_cli[restrict static 1],
                                         int out_srv[restrict static 1])
{
    int cfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (cfd < 0) {
        return -errno;
    }
    int one = 1;
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_addr = {.s_addr = htonl(INADDR_LOOPBACK)},
        .sin_port = htons(port),
    };
    int rc = connect(cfd, (struct sockaddr *)&dst, sizeof(dst));
    if (rc < 0 && errno != EINPROGRESS) {
        int err = -errno;
        close(cfd);
        return err;
    }

    int sfd = -1;
    for (int tries = 0; tries < 1000 && sfd < 0; ++tries) {
        sfd = accept4(lfd, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (sfd < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            int err = -errno;
            close(cfd);
            return err;
        }
    }
    if (sfd < 0) {
        close(cfd);
        return -ETIMEDOUT;
    }
    (void)setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    *out_cli = cfd;
    *out_srv = sfd;
    return 0;
}

[[nodiscard]] static bool verify_ktls_roundtrip(int cfd, int sfd, uint32_t nbytes)
{
    if (nbytes == 0) {
        return true;
    }
    uint8_t send_buf[4096] = {};
    uint8_t recv_buf[4096] = {};
    uint32_t len = nbytes < sizeof(send_buf) ? nbytes : (uint32_t)sizeof(send_buf);
    for (uint32_t i = 0; i < len; ++i) {
        send_buf[i] = (uint8_t)((i * 131U) ^ 0x5AU);
    }

    /* Client -> Server encrypted by kTLS TX, decrypted by kTLS RX */
    ssize_t w = send(cfd, send_buf, len, MSG_NOSIGNAL);
    if (w != (ssize_t)len) {
        return false;
    }
    size_t got = 0;
    for (int tries = 0; tries < 2000 && got < len; ++tries) {
        ssize_t r = recv(sfd, recv_buf + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
        } else if (r < 0 && errno == EAGAIN) {
            continue;
        } else {
            return false;
        }
    }
    if (got != len || memcmp(send_buf, recv_buf, len) != 0) {
        return false;
    }

    /* Server -> Client reverse direction */
    w = send(sfd, recv_buf, len, MSG_NOSIGNAL);
    if (w != (ssize_t)len) {
        return false;
    }
    memset(recv_buf, 0, len);
    got = 0;
    for (int tries = 0; tries < 2000 && got < len; ++tries) {
        ssize_t r = recv(cfd, recv_buf + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
        } else if (r < 0 && errno == EAGAIN) {
            continue;
        } else {
            return false;
        }
    }
    return got == len && memcmp(send_buf, recv_buf, len) == 0;
}

/* ============================================================================
 * Verifiable Linux 6.18 io_uring kTLS Benchmark
 * ============================================================================ */

int kettles_run_bench_uring(const struct KettlesConfig cfg[restrict static 1],
                            struct KettlesBenchReport out[restrict static 1])
{
    *out = (struct KettlesBenchReport){};
    const struct TlsBackendOps *ops = kettles_tls_backend_ops();
    out->backend_name = ops->name;
    out->reactor_name = "io_uring_618";
    out->expect_no_pad = cfg->expect_no_pad;
    out->concurrency = cfg->bench_concurrency > 0 ? cfg->bench_concurrency : 1U;

    enum HandshakeAuthMode cli_auth = HS_AUTH_UNAUTH;
    enum HandshakeAuthMode srv_auth = HS_AUTH_X509;
    if (cfg->bench_auth == KETTLES_BENCH_MTLS) {
        out->auth_name = "mtls";
        cli_auth = HS_AUTH_X509;
    } else if (cfg->bench_auth == KETTLES_BENCH_PSK) {
        out->auth_name = "psk";
        if (!ops->supports_external_psk) {
            return -EOPNOTSUPP;
        }
        cli_auth = HS_AUTH_PSK;
        srv_auth = HS_AUTH_PSK;
    } else {
        out->auth_name = "tls";
    }

    uint32_t conc = out->concurrency;
    uint32_t total_iters = cfg->bench_iters > 0 ? cfg->bench_iters : 100U;
    uint32_t max_slots = conc * 2U;

    struct DaemonEngine eng = {
        .cfg = *cfg,
        .tls_ops = ops,
        .nl_mcast_fd = -1,
        .nl_rpc_fd = -1,
        .sig_fd = -1,
    };

    struct TlsBackendConfig tcfg = {};
    kettles_config_to_tls_cfg(cfg, &tcfg);
    int rc = ops->ctx_create(&tcfg, &eng.tls_ctx);
    if (rc != 0) {
        return rc;
    }

    uint32_t sq_sz = max_slots * 12U;
    if (sq_sz < 256U) {
        sq_sz = 256U;
    }
    rc = uring_init(&eng.ring, sq_sz, sq_sz * 4U, 0);
    if (rc != 0) {
        ops->ctx_destroy(eng.tls_ctx);
        return rc;
    }

    rc = alloc_slot_pool(&eng, max_slots);
    if (rc != 0) {
        uring_destroy(&eng.ring);
        ops->ctx_destroy(eng.tls_ctx);
        return rc;
    }

    uint64_t *latencies = nullptr;
    struct TlsPskEntry bench_psk = {
        .identity = "kettles-bench-psk-01",
        .identity_len = sizeof("kettles-bench-psk-01") - 1U,
        .secret = {0x42, 0x19, 0x77, 0xA5, 0x33, 0xE1, 0x0C, 0x88, 0x55, 0x66, 0x77,
                   0x88, 0x99, 0xAA, 0xBB, 0xCC, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
                   0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01},
        .secret_len = 32,
        .key_serial = 1001,
        .hmac_alg = TLS13_HASH_SHA256,
    };
    uint32_t launched = 0;
    uint32_t done_pairs = 0;
    bool all_ktls_ok = true;
    int64_t hs_elapsed_ns = 0;

    uint16_t port = 0;
    int lfd = create_loopback_listener(&port);
    if (lfd < 0) {
        rc = lfd;
        goto out_free;
    }

    latencies = calloc(total_iters, sizeof(uint64_t));
    if (latencies == nullptr) {
        rc = -ENOMEM;
        goto out_close_lfd;
    }

    while (done_pairs < total_iters) {
        uint32_t batch = total_iters - launched;
        if (batch > conc) {
            batch = conc;
        }

        int *pair_fds_all = calloc((size_t)batch * 2U, sizeof(int));
        if (pair_fds_all == nullptr) {
            rc = -ENOMEM;
            break;
        }
        for (uint32_t b = 0; b < batch * 2U; ++b) {
            pair_fds_all[b] = -1;
        }

        int *init_cli = calloc(batch, sizeof(int));
        int *init_srv = calloc(batch, sizeof(int));
        if (init_cli == nullptr || init_srv == nullptr) {
            free(init_cli);
            free(init_srv);
            free_sized(pair_fds_all, (size_t)batch * 2U * sizeof(int));
            rc = -ENOMEM;
            break;
        }
        for (uint32_t b = 0; b < batch; ++b) {
            rc = create_tcp_pair(lfd, port, &init_cli[b], &init_srv[b]);
            if (rc != 0) {
                for (uint32_t k = 0; k < b; ++k) {
                    close(init_cli[k]);
                    close(init_srv[k]);
                }
                free_sized(init_cli, batch * sizeof(int));
                free_sized(init_srv, batch * sizeof(int));
                free_sized(pair_fds_all, (size_t)batch * 2U * sizeof(int));
                goto out_close_lfd;
            }
        }

        /* Timed handshake + atomic kTLS installation window (excludes TCP setup & data verify) */
        int64_t batch_t0 = mono_now_ns();
        for (uint32_t b = 0; b < batch; ++b) {
            int cfd = init_cli[b];
            int sfd = init_srv[b];

            int64_t t0 = mono_now_ns();
            uint32_t ci = 0;
            uint32_t si = 0;
            struct HandshakeSlot *cs = acquire_free_slot(&eng, &ci);
            struct HandshakeSlot *ss = acquire_free_slot(&eng, &si);
            if (cs == nullptr || ss == nullptr) {
                close(cfd);
                close(sfd);
                rc = -ENOMEM;
                free_sized(init_cli, batch * sizeof(int));
                free_sized(init_srv, batch * sizeof(int));
                free_sized(pair_fds_all, (size_t)batch * 2U * sizeof(int));
                goto out_close_lfd;
            }

            cs->sockfd = cfd;
            cs->role = TLS_ROLE_CLIENT;
            cs->auth_mode = cli_auth;
            cs->start_ns = t0;
            cs->deadline_ns = t0 + 10'000'000'000LL;
            cs->is_bench_slot = true;
            cs->bench_pair_idx = b * 2U;

            ss->sockfd = sfd;
            ss->role = TLS_ROLE_SERVER;
            ss->auth_mode = srv_auth;
            ss->start_ns = t0;
            ss->deadline_ns = t0 + 10'000'000'000LL;
            ss->is_bench_slot = true;
            ss->bench_pair_idx = (b * 2U) + 1U;

            struct TlsHandshakeParams cp = {
                .role = TLS_ROLE_CLIENT,
                .auth_mode = cli_auth,
                .peername = cfg->bench_peername,
                .psks = cli_auth == HS_AUTH_PSK ? &bench_psk : nullptr,
                .num_psks = cli_auth == HS_AUTH_PSK ? 1U : 0U,
            };
            struct TlsHandshakeParams sp = {
                .role = TLS_ROLE_SERVER,
                .auth_mode = srv_auth,
                .psks = srv_auth == HS_AUTH_PSK ? &bench_psk : nullptr,
                .num_psks = srv_auth == HS_AUTH_PSK ? 1U : 0U,
            };

            rc = ops->conn_create(eng.tls_ctx, &cp, &cs->tls_conn);
            if (rc == 0) {
                rc = ops->conn_create(eng.tls_ctx, &sp, &ss->tls_conn);
            }
            if (rc != 0) {
                free_sized(init_cli, batch * sizeof(int));
                free_sized(init_srv, batch * sizeof(int));
                free_sized(pair_fds_all, (size_t)batch * 2U * sizeof(int));
                goto out_close_lfd;
            }

            advance_handshake(&eng, ci);
            advance_handshake(&eng, si);
        }
        free_sized(init_cli, batch * sizeof(int));
        free_sized(init_srv, batch * sizeof(int));
        launched += batch;

        rc = bench_drain_active_slots(&eng, out, latencies, &done_pairs, pair_fds_all);
        hs_elapsed_ns += mono_now_ns() - batch_t0;

        /* Verify real kernel kTLS encryption/decryption on EVERY pair, then close */
        for (uint32_t b = 0; b < batch; ++b) {
            size_t base_idx = (size_t)b * 2U;
            int cfd = pair_fds_all[base_idx];
            int sfd = pair_fds_all[base_idx + 1U];
            if (cfd < 0 || sfd < 0 || !verify_ktls_roundtrip(cfd, sfd, cfg->bench_verify_bytes)) {
                all_ktls_ok = false;
            }
            if (cfd >= 0) {
                close(cfd);
            }
            if (sfd >= 0) {
                close(sfd);
            }
        }
        free_sized(pair_fds_all, (size_t)batch * 2U * sizeof(int));
        if (rc != 0 || eng.stat_failed > 0) {
            if (rc == 0) {
                rc = -EACCES;
            }
            break;
        }
    }

    out->iters_completed = done_pairs;
    out->elapsed_ms = (double)hs_elapsed_ns / 1'000'000.0;
    out->handshakes_per_sec =
        out->elapsed_ms > 0.0 ? ((double)done_pairs * 1000.0) / out->elapsed_ms : 0.0;
    out->total_syscalls = eng.ring.stat_enters;
    out->total_sqes = eng.ring.stat_sqes_submitted;
    out->total_cqes = eng.ring.stat_cqes_reaped;
    out->ktls_verified = all_ktls_ok && (done_pairs == total_iters);
    kettles_compute_latency_stats(done_pairs, latencies, out);
    kettles_read_proc_mem_kb(&out->vm_rss_kb, &out->vm_hwm_kb);

out_close_lfd:
    if (latencies != nullptr) {
        free_sized(latencies, total_iters * sizeof(uint64_t));
    }
    close(lfd);
out_free:
    free_slot_pool(&eng);
    uring_destroy(&eng.ring);
    ops->ctx_destroy(eng.tls_ctx);
    return rc;
}

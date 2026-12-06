/*
 * Self-contained Linux 6.18 UAPI definitions for io_uring, net/handshake,
 * net/tls (kTLS), and Linux keyrings — expressed with C23 fixed-underlying-type
 * enums and compile-time ABI layout assertions.
 *
 * Verified directly against material/linux-6.18/include/uapi/linux/:
 *   - io_uring.h
 *   - io_uring/query.h
 *   - handshake.h
 *   - tls.h
 *   - keyctl.h
 *
 * Deliberately independent of host toolchain kernel headers (which may be
 * older or newer than 6.18) and completely free of liburing / libnl / libkeyutils.
 */
#ifndef KETTLES_UAPI_618_H
#define KETTLES_UAPI_618_H

#include <stddef.h>
#include <stdint.h>

/* ============================================================================
 * Syscall numbers (Linux 6.18 x86_64 & asm-generic)
 * ============================================================================ */

enum Linux618Syscall : long {
    K618_NR_IO_URING_SETUP = 425,
    K618_NR_IO_URING_ENTER = 426,
    K618_NR_IO_URING_REGISTER = 427,
#if defined(__x86_64__)
    K618_NR_ADD_KEY = 248,
    K618_NR_REQUEST_KEY = 249,
    K618_NR_KEYCTL = 250,
#elif defined(__aarch64__)
    K618_NR_ADD_KEY = 217,
    K618_NR_REQUEST_KEY = 218,
    K618_NR_KEYCTL = 219,
#else
#error "Unsupported architecture: define keyctl syscall numbers for target"
#endif
};

/* ============================================================================
 * Linux 6.18 io_uring UAPI Enums (ZERO liburing)
 * ============================================================================ */

/* io_uring_setup(2) flags: bits 0..18 in Linux 6.18 (IORING_SETUP_FLAGS) */
enum UringSetupFlag : uint32_t {
    URING_SETUP_IOPOLL = 1U << 0,
    URING_SETUP_SQPOLL = 1U << 1,
    URING_SETUP_SQ_AFF = 1U << 2,
    URING_SETUP_CQSIZE = 1U << 3,
    URING_SETUP_CLAMP = 1U << 4,
    URING_SETUP_ATTACH_WQ = 1U << 5,
    URING_SETUP_R_DISABLED = 1U << 6,
    URING_SETUP_SUBMIT_ALL = 1U << 7,
    URING_SETUP_COOP_TASKRUN = 1U << 8,
    URING_SETUP_TASKRUN_FLAG = 1U << 9,
    URING_SETUP_SQE128 = 1U << 10,
    URING_SETUP_CQE32 = 1U << 11,
    URING_SETUP_SINGLE_ISSUER = 1U << 12,
    URING_SETUP_DEFER_TASKRUN = 1U << 13,
    URING_SETUP_NO_MMAP = 1U << 14,
    URING_SETUP_REGISTERED_FD_ONLY = 1U << 15,
    URING_SETUP_NO_SQARRAY = 1U << 16,
    URING_SETUP_HYBRID_IOPOLL = 1U << 17,
    URING_SETUP_CQE_MIXED = 1U << 18,
};

/* io_uring_params.features: bits 0..17 in Linux 6.18 */
enum UringFeatureFlag : uint32_t {
    URING_FEAT_SINGLE_MMAP = 1U << 0,
    URING_FEAT_NODROP = 1U << 1,
    URING_FEAT_SUBMIT_STABLE = 1U << 2,
    URING_FEAT_RW_CUR_POS = 1U << 3,
    URING_FEAT_CUR_PERSONALITY = 1U << 4,
    URING_FEAT_FAST_POLL = 1U << 5,
    URING_FEAT_POLL_32BITS = 1U << 6,
    URING_FEAT_SQPOLL_NONFIXED = 1U << 7,
    URING_FEAT_EXT_ARG = 1U << 8,
    URING_FEAT_NATIVE_WORKERS = 1U << 9,
    URING_FEAT_RSRC_TAGS = 1U << 10,
    URING_FEAT_CQE_SKIP = 1U << 11,
    URING_FEAT_LINKED_FILE = 1U << 12,
    URING_FEAT_REG_REG_RING = 1U << 13,
    URING_FEAT_RECVSEND_BUNDLE = 1U << 14,
    URING_FEAT_MIN_TIMEOUT = 1U << 15,
    URING_FEAT_RW_ATTR = 1U << 16,
    URING_FEAT_NO_IOWAIT = 1U << 17,
};

/* io_uring_sqe.opcode (0..62 in Linux 6.18) */
enum UringOp : uint8_t {
    URING_OP_NOP = 0,
    URING_OP_READV = 1,
    URING_OP_WRITEV = 2,
    URING_OP_FSYNC = 3,
    URING_OP_READ_FIXED = 4,
    URING_OP_WRITE_FIXED = 5,
    URING_OP_POLL_ADD = 6,
    URING_OP_POLL_REMOVE = 7,
    URING_OP_SYNC_FILE_RANGE = 8,
    URING_OP_SENDMSG = 9,
    URING_OP_RECVMSG = 10,
    URING_OP_TIMEOUT = 11,
    URING_OP_TIMEOUT_REMOVE = 12,
    URING_OP_ACCEPT = 13,
    URING_OP_ASYNC_CANCEL = 14,
    URING_OP_LINK_TIMEOUT = 15,
    URING_OP_CONNECT = 16,
    URING_OP_FALLOCATE = 17,
    URING_OP_OPENAT = 18,
    URING_OP_CLOSE = 19,
    URING_OP_FILES_UPDATE = 20,
    URING_OP_STATX = 21,
    URING_OP_READ = 22,
    URING_OP_WRITE = 23,
    URING_OP_FADVISE = 24,
    URING_OP_MADVISE = 25,
    URING_OP_SEND = 26,
    URING_OP_RECV = 27,
    URING_OP_OPENAT2 = 28,
    URING_OP_EPOLL_CTL = 29,
    URING_OP_SPLICE = 30,
    URING_OP_PROVIDE_BUFFERS = 31,
    URING_OP_REMOVE_BUFFERS = 32,
    URING_OP_TEE = 33,
    URING_OP_SHUTDOWN = 34,
    URING_OP_RENAMEAT = 35,
    URING_OP_UNLINKAT = 36,
    URING_OP_MKDIRAT = 37,
    URING_OP_SYMLINKAT = 38,
    URING_OP_LINKAT = 39,
    URING_OP_MSG_RING = 40,
    URING_OP_FSETXATTR = 41,
    URING_OP_SETXATTR = 42,
    URING_OP_FGETXATTR = 43,
    URING_OP_GETXATTR = 44,
    URING_OP_SOCKET = 45,
    URING_OP_URING_CMD = 46,
    URING_OP_SEND_ZC = 47,
    URING_OP_SENDMSG_ZC = 48,
    URING_OP_READ_MULTISHOT = 49,
    URING_OP_WAITID = 50,
    URING_OP_FUTEX_WAIT = 51,
    URING_OP_FUTEX_WAKE = 52,
    URING_OP_FUTEX_WAITV = 53,
    URING_OP_FIXED_FD_INSTALL = 54,
    URING_OP_FTRUNCATE = 55,
    URING_OP_BIND = 56,
    URING_OP_LISTEN = 57,
    URING_OP_RECV_ZC = 58,
    URING_OP_EPOLL_WAIT = 59,
    URING_OP_READV_FIXED = 60,
    URING_OP_WRITEV_FIXED = 61,
    URING_OP_PIPE = 62,
    URING_OP_LAST = 63,
};

/* io_uring_sqe.flags */
enum UringSqeFlag : uint8_t {
    URING_SQE_FIXED_FILE = 1U << 0,
    URING_SQE_IO_DRAIN = 1U << 1,
    URING_SQE_IO_LINK = 1U << 2,
    URING_SQE_IO_HARDLINK = 1U << 3,
    URING_SQE_ASYNC = 1U << 4,
    URING_SQE_BUFFER_SELECT = 1U << 5,
    URING_SQE_CQE_SKIP_SUCCESS = 1U << 6,
};

/* io_uring_sqe.ioprio for SEND/RECV */
enum UringRecvSendFlag : uint16_t {
    URING_RECVSEND_POLL_FIRST = 1U << 0,
    URING_RECV_MULTISHOT = 1U << 1,
    URING_RECVSEND_FIXED_BUF = 1U << 2,
    URING_SEND_ZC_REPORT_USAGE = 1U << 3,
    URING_RECVSEND_BUNDLE = 1U << 4,
    URING_SEND_VECTORIZED = 1U << 5,
};

/* io_uring_sqe.cancel_flags */
enum UringCancelFlag : uint32_t {
    URING_CANCEL_ALL = 1U << 0,
    URING_CANCEL_FD = 1U << 1,
    URING_CANCEL_ANY = 1U << 2,
    URING_CANCEL_FD_FIXED = 1U << 3,
    URING_CANCEL_USERDATA = 1U << 4,
    URING_CANCEL_OP = 1U << 5,
};

/* io_uring_cqe.flags */
enum UringCqeFlag : uint32_t {
    URING_CQE_F_BUFFER = 1U << 0,
    URING_CQE_F_MORE = 1U << 1,
    URING_CQE_F_SOCK_NONEMPTY = 1U << 2,
    URING_CQE_F_NOTIF = 1U << 3,
    URING_CQE_F_BUF_MORE = 1U << 4,
    URING_CQE_F_SKIP = 1U << 5,
    URING_CQE_F_32 = 1U << 15,
};

constexpr unsigned URING_CQE_BUFFER_SHIFT = 16U;

/* sq_ring->flags */
enum UringSqRingFlag : uint32_t {
    URING_SQ_NEED_WAKEUP = 1U << 0,
    URING_SQ_CQ_OVERFLOW = 1U << 1,
    URING_SQ_TASKRUN = 1U << 2,
};

/* io_uring_enter(2) flags (bits 0..7 in Linux 6.18) */
enum UringEnterFlag : uint32_t {
    URING_ENTER_GETEVENTS = 1U << 0,
    URING_ENTER_SQ_WAKEUP = 1U << 1,
    URING_ENTER_SQ_WAIT = 1U << 2,
    URING_ENTER_EXT_ARG = 1U << 3,
    URING_ENTER_REGISTERED_RING = 1U << 4,
    URING_ENTER_ABS_TIMER = 1U << 5,
    URING_ENTER_EXT_ARG_REG = 1U << 6,
    URING_ENTER_NO_IOWAIT = 1U << 7,
};

/* io_uring_register(2) opcodes (0..35 in Linux 6.18) */
enum UringRegisterOp : uint32_t {
    URING_REG_BUFFERS = 0,
    URING_REG_UNREG_BUFFERS = 1,
    URING_REG_FILES = 2,
    URING_REG_UNREG_FILES = 3,
    URING_REG_EVENTFD = 4,
    URING_REG_UNREG_EVENTFD = 5,
    URING_REG_FILES_UPDATE = 6,
    URING_REG_EVENTFD_ASYNC = 7,
    URING_REG_PROBE = 8,
    URING_REG_PERSONALITY = 9,
    URING_REG_UNREG_PERSONALITY = 10,
    URING_REG_RESTRICTIONS = 11,
    URING_REG_ENABLE_RINGS = 12,
    URING_REG_FILES2 = 13,
    URING_REG_FILES_UPDATE2 = 14,
    URING_REG_BUFFERS2 = 15,
    URING_REG_BUFFERS_UPDATE = 16,
    URING_REG_IOWQ_AFF = 17,
    URING_REG_UNREG_IOWQ_AFF = 18,
    URING_REG_IOWQ_MAX_WORKERS = 19,
    URING_REG_RING_FDS = 20,
    URING_REG_UNREG_RING_FDS = 21,
    URING_REG_PBUF_RING = 22,
    URING_REG_UNREG_PBUF_RING = 23,
    URING_REG_SYNC_CANCEL = 24,
    URING_REG_FILE_ALLOC_RANGE = 25,
    URING_REG_PBUF_STATUS = 26,
    URING_REG_NAPI = 27,
    URING_REG_UNREG_NAPI = 28,
    URING_REG_CLOCK = 29,
    URING_REG_CLONE_BUFFERS = 30,
    URING_REG_SEND_MSG_RING = 31,
    URING_REG_ZCRX_IFQ = 32,
    URING_REG_RESIZE_RINGS = 33,
    URING_REG_MEM_REGION = 34,
    URING_REG_QUERY = 35,
    URING_REG_LAST = 36,
    URING_REG_USE_REGISTERED_RING = 1U << 31,
};

/* io_uring_socket_op for IORING_OP_URING_CMD on sockets (Linux 6.18) */
enum UringSocketOp : uint32_t {
    URING_SOCK_OP_SIOCINQ = 0,
    URING_SOCK_OP_SIOCOUTQ = 1,
    URING_SOCK_OP_GETSOCKOPT = 2,
    URING_SOCK_OP_SETSOCKOPT = 3,
    URING_SOCK_OP_TX_TIMESTAMP = 4,
};

enum UringPbufFlag : uint16_t {
    URING_PBUF_MMAP = 1U << 0,
    URING_PBUF_INC = 1U << 1,
};

enum UringMemRegionType : uint32_t {
    URING_MEM_REGION_TYPE_USER = 1U,
};

enum UringMemRegionRegFlag : uint64_t {
    URING_MEM_REGION_REG_WAIT_ARG = 1ULL,
};

enum UringRegWaitFlag : uint32_t {
    URING_REG_WAIT_TS = 1U << 0,
};

enum UringRsrcFlag : uint32_t {
    URING_RSRC_REGISTER_SPARSE = 1U << 0,
};

enum UringQueryOp : uint32_t {
    URING_QUERY_OPCODES = 0,
};

/* ============================================================================
 * Linux 6.18 io_uring UAPI Structs + Compile-Time ABI Verification
 * ============================================================================ */

struct K618Timespec {
    int64_t tv_sec;
    int64_t tv_nsec;
};
static_assert(sizeof(struct K618Timespec) == 16);

struct K618UringSqe {
    uint8_t opcode;
    uint8_t flags;
    uint16_t ioprio;
    int32_t fd;
    union {
        uint64_t off;
        uint64_t addr2;
        struct {
            uint32_t cmd_op;
            uint32_t pad1;
        };
    };
    union {
        uint64_t addr;
        uint64_t splice_off_in;
        struct {
            uint32_t level;
            uint32_t optname;
        };
    };
    uint32_t len;
    union {
        uint32_t rw_flags;
        uint32_t msg_flags;
        uint32_t timeout_flags;
        uint32_t cancel_flags;
        uint32_t uring_cmd_flags;
        uint32_t poll32_events;
        uint32_t nop_flags;
    };
    uint64_t user_data;
    union {
        uint16_t buf_index;
        uint16_t buf_group;
    };
    uint16_t personality;
    union {
        int32_t splice_fd_in;
        uint32_t file_index;
        uint32_t optlen;
        struct {
            uint16_t addr_len;
            uint16_t pad3;
        };
    };
    union {
        struct {
            uint64_t addr3;
            uint64_t pad2;
        };
        uint64_t optval;
    };
};
static_assert(sizeof(struct K618UringSqe) == 64);
static_assert(offsetof(struct K618UringSqe, off) == 8);
static_assert(offsetof(struct K618UringSqe, addr) == 16);
static_assert(offsetof(struct K618UringSqe, len) == 24);
static_assert(offsetof(struct K618UringSqe, msg_flags) == 28);
static_assert(offsetof(struct K618UringSqe, user_data) == 32);
static_assert(offsetof(struct K618UringSqe, buf_group) == 40);
static_assert(offsetof(struct K618UringSqe, personality) == 42);
static_assert(offsetof(struct K618UringSqe, optlen) == 44);
static_assert(offsetof(struct K618UringSqe, optval) == 48);

struct K618UringCqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
static_assert(sizeof(struct K618UringCqe) == 16);

struct K618SqringOffsets {
    uint32_t head;
    uint32_t tail;
    uint32_t ring_mask;
    uint32_t ring_entries;
    uint32_t flags;
    uint32_t dropped;
    uint32_t array;
    uint32_t resv1;
    uint64_t user_addr;
};
static_assert(sizeof(struct K618SqringOffsets) == 40);

struct K618CqringOffsets {
    uint32_t head;
    uint32_t tail;
    uint32_t ring_mask;
    uint32_t ring_entries;
    uint32_t overflow;
    uint32_t cqes;
    uint32_t flags;
    uint32_t resv1;
    uint64_t user_addr;
};
static_assert(sizeof(struct K618CqringOffsets) == 40);

struct K618UringParams {
    uint32_t sq_entries;
    uint32_t cq_entries;
    uint32_t flags;
    uint32_t sq_thread_cpu;
    uint32_t sq_thread_idle;
    uint32_t features;
    uint32_t wq_fd;
    uint32_t resv[3];
    struct K618SqringOffsets sq_off;
    struct K618CqringOffsets cq_off;
};
static_assert(sizeof(struct K618UringParams) == 120);

struct K618UringRegionDesc {
    uint64_t user_addr;
    uint64_t size;
    uint32_t flags;
    uint32_t id;
    uint64_t mmap_offset;
    uint64_t resv[4];
};
static_assert(sizeof(struct K618UringRegionDesc) == 64);

struct K618UringMemRegionReg {
    uint64_t region_uptr;
    uint64_t flags;
    uint64_t resv[2];
};
static_assert(sizeof(struct K618UringMemRegionReg) == 32);

struct K618UringRegWait {
    struct K618Timespec ts;
    uint32_t min_wait_usec;
    uint32_t flags;
    uint64_t sigmask;
    uint32_t sigmask_sz;
    uint32_t pad[3];
    uint64_t pad2[2];
};
static_assert(sizeof(struct K618UringRegWait) == 64);

struct K618UringRsrcRegister {
    uint32_t nr;
    uint32_t flags;
    uint64_t resv2;
    uint64_t data;
    uint64_t tags;
};
static_assert(sizeof(struct K618UringRsrcRegister) == 32);

struct K618UringRsrcUpdate {
    uint32_t offset;
    uint32_t resv;
    uint64_t data;
};
static_assert(sizeof(struct K618UringRsrcUpdate) == 16);

struct K618UringBuf {
    uint64_t addr;
    uint32_t len;
    uint16_t bid;
    uint16_t resv;
};
static_assert(sizeof(struct K618UringBuf) == 16);

/* First 16 bytes overlay tail at offset 14 (resv field of bufs[0]) */
struct K618UringBufRing {
    union {
        struct {
            uint64_t resv1;
            uint32_t resv2;
            uint16_t resv3;
            uint16_t tail;
        };
        struct K618UringBuf bufs[1];
    };
};
static_assert(offsetof(struct K618UringBufRing, tail) == 14);

struct K618UringBufReg {
    uint64_t ring_addr;
    uint32_t ring_entries;
    uint16_t bgid;
    uint16_t flags;
    uint32_t min_left;
    uint32_t resv[5];
};
static_assert(sizeof(struct K618UringBufReg) == 40);

struct K618UringQueryHdr {
    uint64_t next_entry;
    uint64_t query_data;
    uint32_t query_op;
    uint32_t size;
    int32_t result;
    uint32_t resv[3];
};
static_assert(sizeof(struct K618UringQueryHdr) == 40);

struct K618UringQueryOpcode {
    uint32_t nr_request_opcodes;
    uint32_t nr_register_opcodes;
    uint64_t feature_flags;
    uint64_t ring_setup_flags;
    uint64_t enter_flags;
    uint64_t sqe_flags;
    uint32_t nr_query_opcodes;
    uint32_t pad;
};
static_assert(sizeof(struct K618UringQueryOpcode) == 48);

/* ============================================================================
 * Linux 6.18 Generic Netlink Handshake UAPI (include/uapi/linux/handshake.h)
 * ============================================================================ */

constexpr char K618_HANDSHAKE_FAMILY_NAME[] = "handshake";
constexpr uint8_t K618_HANDSHAKE_FAMILY_VERSION = 1;
constexpr char K618_HANDSHAKE_MCGRP_TLSHD[] = "tlshd";

enum HandshakeHandlerClass : uint32_t {
    HS_HANDLER_CLASS_NONE = 0,
    HS_HANDLER_CLASS_TLSHD = 1,
    HS_HANDLER_CLASS_MAX = 2,
};

enum HandshakeMsgType : uint32_t {
    HS_MSG_TYPE_UNSPEC = 0,
    HS_MSG_TYPE_CLIENTHELLO = 1,
    HS_MSG_TYPE_SERVERHELLO = 2,
};

enum HandshakeAuthMode : uint32_t {
    HS_AUTH_UNSPEC = 0,
    HS_AUTH_UNAUTH = 1,
    HS_AUTH_PSK = 2,
    HS_AUTH_X509 = 3,
};

enum HandshakeX509Attr : uint16_t {
    HS_A_X509_CERT = 1,
    HS_A_X509_PRIVKEY = 2,
};

enum HandshakeAcceptAttr : uint16_t {
    HS_A_ACCEPT_SOCKFD = 1,
    HS_A_ACCEPT_HANDLER_CLASS = 2,
    HS_A_ACCEPT_MESSAGE_TYPE = 3,
    HS_A_ACCEPT_TIMEOUT = 4,
    HS_A_ACCEPT_AUTH_MODE = 5,
    HS_A_ACCEPT_PEER_IDENTITY = 6,
    HS_A_ACCEPT_CERTIFICATE = 7,
    HS_A_ACCEPT_PEERNAME = 8,
    HS_A_ACCEPT_KEYRING = 9,
};

enum HandshakeDoneAttr : uint16_t {
    HS_A_DONE_STATUS = 1,
    HS_A_DONE_SOCKFD = 2,
    HS_A_DONE_REMOTE_AUTH = 3,
};

enum HandshakeCmd : uint8_t {
    HS_CMD_READY = 1,
    HS_CMD_ACCEPT = 2,
    HS_CMD_DONE = 3,
};

/* ============================================================================
 * Linux 6.18 kTLS UAPI (include/uapi/linux/tls.h)
 * ============================================================================ */

constexpr int K618_SOL_TCP = 6;
constexpr int K618_TCP_ULP = 31;
constexpr int K618_SOL_TLS = 282;

enum KtlsSockopt : int {
    KTLS_OPT_TX = 1,
    KTLS_OPT_RX = 2,
    KTLS_OPT_TX_ZEROCOPY_RO = 3,
    KTLS_OPT_RX_EXPECT_NO_PAD = 4,
};

enum KtlsVersion : uint16_t {
    KTLS_VER_1_2 = 0x0303,
    KTLS_VER_1_3 = 0x0304,
};

enum KtlsCipher : uint16_t {
    KTLS_CIPHER_AES_GCM_128 = 51,
    KTLS_CIPHER_AES_GCM_256 = 52,
    KTLS_CIPHER_AES_CCM_128 = 53,
    KTLS_CIPHER_CHACHA20_POLY1305 = 54,
    KTLS_CIPHER_SM4_GCM = 55,
    KTLS_CIPHER_SM4_CCM = 56,
};

struct K618TlsCryptoInfo {
    uint16_t version;
    uint16_t cipher_type;
};
static_assert(sizeof(struct K618TlsCryptoInfo) == 4);

struct K618Tls12AesGcm128 {
    struct K618TlsCryptoInfo info;
    uint8_t iv[8];
    uint8_t key[16];
    uint8_t salt[4];
    uint8_t rec_seq[8];
};
static_assert(sizeof(struct K618Tls12AesGcm128) == 40);

struct K618Tls12AesGcm256 {
    struct K618TlsCryptoInfo info;
    uint8_t iv[8];
    uint8_t key[32];
    uint8_t salt[4];
    uint8_t rec_seq[8];
};
static_assert(sizeof(struct K618Tls12AesGcm256) == 56);

struct K618Tls12AesCcm128 {
    struct K618TlsCryptoInfo info;
    uint8_t iv[8];
    uint8_t key[16];
    uint8_t salt[4];
    uint8_t rec_seq[8];
};
static_assert(sizeof(struct K618Tls12AesCcm128) == 40);

struct K618Tls12ChaCha20Poly1305 {
    struct K618TlsCryptoInfo info;
    uint8_t iv[12];
    uint8_t key[32];
    uint8_t rec_seq[8];
};
static_assert(sizeof(struct K618Tls12ChaCha20Poly1305) == 56);

/* Union carrying any Linux 6.18 TLS 1.3 kTLS crypto_info + exact byte length */
struct KtlsCryptoBlob {
    union {
        struct K618TlsCryptoInfo hdr;
        struct K618Tls12AesGcm128 gcm128;
        struct K618Tls12AesGcm256 gcm256;
        struct K618Tls12AesCcm128 ccm128;
        struct K618Tls12ChaCha20Poly1305 chacha;
    } u;
    uint32_t len;
};
static_assert(sizeof(struct KtlsCryptoBlob) == 60);

/* ============================================================================
 * Linux Keyring Syscall Enums (ZERO libkeyutils)
 * ============================================================================ */

enum KeySpec : int32_t {
    KEY_SPEC_THREAD_KEYRING = -1,
    KEY_SPEC_PROCESS_KEYRING = -2,
    KEY_SPEC_SESSION_KEYRING = -3,
    KEY_SPEC_USER_KEYRING = -4,
    KEY_SPEC_USER_SESSION_KEYRING = -5,
    KEY_SPEC_GROUP_KEYRING = -6,
    KEY_SPEC_REQKEY_AUTH_KEY = -7,
};

enum KeyctlCmd : int {
    K618_KEYCTL_GET_KEYRING_ID = 0,
    K618_KEYCTL_JOIN_SESSION_KEYRING = 1,
    K618_KEYCTL_UPDATE = 2,
    K618_KEYCTL_REVOKE = 3,
    K618_KEYCTL_DESCRIBE = 6,
    K618_KEYCTL_LINK = 8,
    K618_KEYCTL_UNLINK = 9,
    K618_KEYCTL_SEARCH = 10,
    K618_KEYCTL_READ = 11,
    K618_KEYCTL_SET_TIMEOUT = 15,
};

#endif /* KETTLES_UAPI_618_H */

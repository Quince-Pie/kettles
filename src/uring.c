#include "uring.h"
#include "profile.h"

#include <errno.h>
#include <stdbit.h>
#include <stdckdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

static inline long sys_io_uring_setup(uint32_t entries, struct K618UringParams *params)
{
    long r = syscall(K618_NR_IO_URING_SETUP, entries, params);
    return r < 0 ? -errno : r;
}

static inline long sys_io_uring_enter(uint32_t fd, uint32_t to_submit, uint32_t min_complete,
                                      uint32_t flags, const void *argp, size_t argsz)
{
#if defined(__x86_64__) && defined(__linux__)
    long ret;
    register unsigned long r10 __asm__("r10") = (unsigned long)flags;
    register const void *r8 __asm__("r8") = argp;
    register size_t r9 __asm__("r9") = argsz;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"((long)K618_NR_IO_URING_ENTER), "D"((unsigned long)fd),
                       "S"((unsigned long)to_submit), "d"((unsigned long)min_complete), "r"(r10),
                       "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
#else
    long r = syscall(K618_NR_IO_URING_ENTER, fd, to_submit, min_complete, flags, argp, argsz);
    return r < 0 ? -errno : r;
#endif
}

static inline long sys_io_uring_register(uint32_t fd, uint32_t opcode, void *arg, uint32_t nr_args)
{
    long r = syscall(K618_NR_IO_URING_REGISTER, fd, opcode, arg, nr_args);
    return r < 0 ? -errno : r;
}

[[nodiscard]] static inline size_t page_align_up(size_t sz) KTLS_UNSEQUENCED
{
    size_t rem = sz % KTLS_PAGE_SIZE;
    if (rem == 0) {
        return sz == 0 ? KTLS_PAGE_SIZE : sz;
    }
    size_t out = 0;
    if (ckd_add(&out, sz, KTLS_PAGE_SIZE - rem)) {
        return 0;
    }
    return out;
}

[[nodiscard]] static void *alloc_anon_pages(size_t bytes)
{
    size_t aligned = page_align_up(bytes);
    if (aligned == 0) {
        return nullptr;
    }
    void *p = mmap(nullptr, aligned, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        return nullptr;
    }
    return p;
}

int uring_query_capabilities(struct UringCapabilities out[restrict static 1])
{
    *out = (struct UringCapabilities){};

    struct K618UringQueryOpcode qop = {};
    struct K618UringQueryHdr hdr = {
        .next_entry = 0,
        .query_data = (uint64_t)(uintptr_t)&qop,
        .query_op = URING_QUERY_OPCODES,
        .size = sizeof(qop),
        .result = 0,
    };

    long ret = sys_io_uring_register(~0U, URING_REG_QUERY, &hdr, 0);
    if (ret < 0) {
        return (int)ret;
    }
    if (hdr.result < 0) {
        return hdr.result;
    }

    out->nr_request_opcodes = qop.nr_request_opcodes;
    out->nr_register_opcodes = qop.nr_register_opcodes;
    out->feature_flags = qop.feature_flags;
    out->ring_setup_flags = qop.ring_setup_flags;
    out->enter_flags = qop.enter_flags;
    out->sqe_flags = qop.sqe_flags;
    out->nr_query_opcodes = qop.nr_query_opcodes;
    return 0;
}

int uring_init(struct Uring ring[restrict static 1], uint32_t sq_entries, uint32_t cq_entries,
               uint32_t fixed_file_slots)
{
    *ring = (struct Uring){};

    if (sq_entries == 0 || cq_entries < sq_entries) {
        return -EINVAL;
    }

    uint32_t sq_pow2 = stdc_bit_ceil(sq_entries);
    uint32_t cq_pow2 = stdc_bit_ceil(cq_entries);
    if (sq_pow2 == 0 || cq_pow2 == 0 || sq_pow2 > 32768U || cq_pow2 > 65536U) {
        return -EINVAL;
    }

    /*
     * Allocate user-backed ring_region (struct io_rings + cqes[], no sq_array[])
     * and sq_region (sqes[]) before io_uring_setup(IORING_SETUP_NO_MMAP).
     * 256 bytes comfortably covers sizeof(struct io_rings) across 64B..256B cachelines.
     */
    size_t cqe_bytes = 0;
    size_t ring_raw = 0;
    size_t sqe_raw = 0;
    if (ckd_mul(&cqe_bytes, (size_t)cq_pow2, sizeof(struct K618UringCqe)) ||
        ckd_add(&ring_raw, (size_t)256, cqe_bytes) ||
        ckd_mul(&sqe_raw, (size_t)sq_pow2, sizeof(struct K618UringSqe))) {
        return -EOVERFLOW;
    }

    size_t ring_sz = page_align_up(ring_raw);
    size_t sqe_sz = page_align_up(sqe_raw);
    if (ring_sz == 0 || sqe_sz == 0) {
        return -EOVERFLOW;
    }

    void *ring_mem = alloc_anon_pages(ring_sz);
    if (ring_mem == nullptr) {
        return -ENOMEM;
    }
    void *sqe_mem = alloc_anon_pages(sqe_sz);
    if (sqe_mem == nullptr) {
        munmap(ring_mem, ring_sz);
        return -ENOMEM;
    }

    /* Wait region: 1 page = 4096 bytes -> 63 usable 64-byte slots (0..62) on Linux 6.18. */
    size_t wait_sz = KTLS_PAGE_SIZE;
    void *wait_mem = alloc_anon_pages(wait_sz);
    if (wait_mem == nullptr) {
        munmap(sqe_mem, sqe_sz);
        munmap(ring_mem, ring_sz);
        return -ENOMEM;
    }

    struct K618UringParams p = {
        .cq_entries = cq_pow2,
        .flags = URING_SETUP_SINGLE_ISSUER | URING_SETUP_DEFER_TASKRUN | URING_SETUP_TASKRUN_FLAG |
                 URING_SETUP_NO_SQARRAY | URING_SETUP_SUBMIT_ALL | URING_SETUP_CQSIZE |
                 URING_SETUP_NO_MMAP | URING_SETUP_REGISTERED_FD_ONLY | URING_SETUP_R_DISABLED,
        .sq_off = {.user_addr = (uint64_t)(uintptr_t)sqe_mem},
        .cq_off = {.user_addr = (uint64_t)(uintptr_t)ring_mem},
    };

    long ret = sys_io_uring_setup(sq_pow2, &p);
    if (ret < 0) {
        munmap(wait_mem, wait_sz);
        munmap(sqe_mem, sqe_sz);
        munmap(ring_mem, ring_sz);
        return (int)ret;
    }

    uint32_t ring_idx = (uint32_t)ret;
    uint32_t reg_flag = URING_REG_USE_REGISTERED_RING;

    ring->ring_idx = ring_idx;
    ring->sq_entries = p.sq_entries;
    ring->cq_entries = p.cq_entries;
    ring->sq_mask = p.sq_entries - 1U;
    ring->cq_mask = p.cq_entries - 1U;
    ring->ring_mem = ring_mem;
    ring->ring_mem_size = ring_sz;
    ring->sqe_mem = sqe_mem;
    ring->sqe_mem_size = sqe_sz;
    ring->wait_region = wait_mem;
    ring->wait_region_size = wait_sz;
    ring->features = p.features;
    ring->registered_only = true;
    ring->has_no_iowait = (p.features & URING_FEAT_NO_IOWAIT) != 0;

    uintptr_t base = (uintptr_t)ring_mem;
    ring->sq_head = (_Atomic uint32_t *)(base + p.sq_off.head);
    ring->sq_tail = (_Atomic uint32_t *)(base + p.sq_off.tail);
    ring->sq_flags = (_Atomic uint32_t *)(base + p.sq_off.flags);
    ring->cq_head = (_Atomic uint32_t *)(base + p.cq_off.head);
    ring->cq_tail = (_Atomic uint32_t *)(base + p.cq_off.tail);
    ring->cq_overflow = (_Atomic uint32_t *)(base + p.cq_off.overflow);
    ring->cqes = (struct K618UringCqe *)(base + p.cq_off.cqes);
    ring->sqes = sqe_mem;

    /* Register user-backed REG_WAIT_ARG region while ring is still R_DISABLED. */
    struct K618UringRegionDesc rd = {
        .user_addr = (uint64_t)(uintptr_t)wait_mem,
        .size = wait_sz,
        .flags = URING_MEM_REGION_TYPE_USER,
    };
    struct K618UringMemRegionReg mreg = {
        .region_uptr = (uint64_t)(uintptr_t)&rd,
        .flags = URING_MEM_REGION_REG_WAIT_ARG,
    };
    ret = sys_io_uring_register(ring_idx, URING_REG_MEM_REGION | reg_flag, &mreg, 1);
    if (ret < 0) {
        uring_destroy(ring);
        return (int)ret;
    }
    ring->has_reg_wait = true;

    /* Initialize wait slots: slot 0 = infinite idle wait; slot 1 = dynamic deadline. */
    ring->wait_region[URING_WAIT_SLOT_IDLE] = (struct K618UringRegWait){};
    ring->wait_region[URING_WAIT_SLOT_DEADLINE] = (struct K618UringRegWait){
        .flags = URING_REG_WAIT_TS,
    };

    /* Register sparse fixed file table for long-lived netlink + signalfd sockets. */
    if (fixed_file_slots > 0) {
        struct K618UringRsrcRegister rr = {
            .nr = fixed_file_slots,
            .flags = URING_RSRC_REGISTER_SPARSE,
            .data = 0,
            .tags = 0,
        };
        ret = sys_io_uring_register(ring_idx, URING_REG_FILES2 | reg_flag, &rr, sizeof(rr));
        if (ret < 0) {
            uring_destroy(ring);
            return (int)ret;
        }
        ring->fixed_file_slots = fixed_file_slots;
    }

    /* Enable the ring, binding SINGLE_ISSUER ownership to the current thread. */
    ret = sys_io_uring_register(ring_idx, URING_REG_ENABLE_RINGS | reg_flag, nullptr, 0);
    if (ret < 0) {
        uring_destroy(ring);
        return (int)ret;
    }

    ring->initialized = true;
    return 0;
}

void uring_destroy(struct Uring ring[restrict static 1])
{
    if (ring->registered_only && ring->ring_mem != nullptr) {
        struct K618UringRsrcUpdate up = {
            .offset = ring->ring_idx,
            .resv = 0,
            .data = 0,
        };
        (void)sys_io_uring_register(
            ring->ring_idx, URING_REG_UNREG_RING_FDS | URING_REG_USE_REGISTERED_RING, &up, 1);
    }
    if (ring->wait_region != nullptr) {
        munmap(ring->wait_region, ring->wait_region_size);
    }
    if (ring->sqe_mem != nullptr) {
        munmap(ring->sqe_mem, ring->sqe_mem_size);
    }
    if (ring->ring_mem != nullptr) {
        munmap(ring->ring_mem, ring->ring_mem_size);
    }
    *ring = (struct Uring){};
}

int uring_register_fixed_fd(struct Uring ring[restrict static 1], uint32_t slot, int fd)
{
    if (!ring->initialized || slot >= ring->fixed_file_slots) {
        return -EINVAL;
    }
    int32_t fds[1] = {(int32_t)fd};
    struct K618UringRsrcUpdate up = {
        .offset = slot,
        .resv = 0,
        .data = (uint64_t)(uintptr_t)fds,
    };
    long ret = sys_io_uring_register(
        ring->ring_idx, URING_REG_FILES_UPDATE | URING_REG_USE_REGISTERED_RING, &up, 1);
    return ret < 0 ? (int)ret : 0;
}

int uring_pbuf_init(struct Uring ring[restrict static 1],
                    struct UringPbufGroup grp[restrict static 1], uint16_t bgid, uint32_t num_bufs,
                    uint32_t buf_size, bool incremental, uint32_t min_left)
{
    *grp = (struct UringPbufGroup){};

    if (!ring->initialized || num_bufs == 0 || !stdc_has_single_bit(num_bufs) ||
        num_bufs > 32768U || buf_size == 0) {
        return -EINVAL;
    }
    if (incremental && min_left >= buf_size) {
        return -EINVAL;
    }

    size_t ring_raw = 0;
    size_t slab_raw = 0;
    if (ckd_mul(&ring_raw, (size_t)num_bufs, sizeof(struct K618UringBuf)) ||
        ckd_mul(&slab_raw, (size_t)num_bufs, (size_t)buf_size)) {
        return -EOVERFLOW;
    }

    size_t ring_bytes = page_align_up(ring_raw);
    size_t slab_bytes = page_align_up(slab_raw);
    if (ring_bytes == 0 || slab_bytes == 0) {
        return -EOVERFLOW;
    }

    void *ring_mem = alloc_anon_pages(ring_bytes);
    if (ring_mem == nullptr) {
        return -ENOMEM;
    }
    void *slab_mem = alloc_anon_pages(slab_bytes);
    if (slab_mem == nullptr) {
        munmap(ring_mem, ring_bytes);
        return -ENOMEM;
    }

    uint32_t *offsets = calloc(num_bufs, sizeof(uint32_t));
    if (offsets == nullptr) {
        munmap(slab_mem, slab_bytes);
        munmap(ring_mem, ring_bytes);
        return -ENOMEM;
    }

    struct K618UringBufReg reg = {
        .ring_addr = (uint64_t)(uintptr_t)ring_mem,
        .ring_entries = num_bufs,
        .bgid = bgid,
        .flags = incremental ? URING_PBUF_INC : 0,
        .min_left = incremental ? min_left : 0,
    };

    long ret = sys_io_uring_register(ring->ring_idx,
                                     URING_REG_PBUF_RING | URING_REG_USE_REGISTERED_RING, &reg, 1);
    if (ret < 0) {
        free_sized(offsets, (size_t)num_bufs * sizeof(uint32_t));
        munmap(slab_mem, slab_bytes);
        munmap(ring_mem, ring_bytes);
        return (int)ret;
    }

    grp->ring = ring_mem;
    grp->slab = slab_mem;
    grp->offsets = offsets;
    grp->ring_bytes = ring_bytes;
    grp->slab_bytes = slab_bytes;
    grp->buf_size = buf_size;
    grp->num_bufs = num_bufs;
    grp->mask = num_bufs - 1U;
    grp->bgid = bgid;
    grp->cached_tail = 0;
    grp->min_left = min_left;
    grp->incremental = incremental;

    /* Populate all initial buffers and publish tail with release ordering. */
    for (uint32_t i = 0; i < num_bufs; ++i) {
        struct K618UringBuf *b = &grp->ring->bufs[i];
        b->addr = (uint64_t)(uintptr_t)(grp->slab + ((size_t)i * (size_t)buf_size));
        b->len = buf_size;
        b->bid = (uint16_t)i;
    }
    grp->cached_tail = (uint16_t)num_bufs;
    uring_pbuf_commit(grp);
    return 0;
}

void uring_pbuf_destroy(struct Uring ring[restrict static 1],
                        struct UringPbufGroup grp[restrict static 1])
{
    if (grp->ring != nullptr && ring->initialized) {
        struct K618UringBufReg reg = {
            .bgid = grp->bgid,
        };
        (void)sys_io_uring_register(
            ring->ring_idx, URING_REG_UNREG_PBUF_RING | URING_REG_USE_REGISTERED_RING, &reg, 1);
    }
    if (grp->offsets != nullptr) {
        free_sized(grp->offsets, (size_t)grp->num_bufs * sizeof(uint32_t));
    }
    if (grp->slab != nullptr) {
        munmap(grp->slab, grp->slab_bytes);
    }
    if (grp->ring != nullptr) {
        munmap(grp->ring, grp->ring_bytes);
    }
    *grp = (struct UringPbufGroup){};
}

void uring_pbuf_cqe_slice(const struct UringPbufGroup grp[restrict static 1],
                          const struct K618UringCqe cqe[restrict static 1],
                          const uint8_t *out_ptr[restrict static 1],
                          uint16_t out_bid[restrict static 1])
{
    uint16_t bid = (uint16_t)(cqe->flags >> URING_CQE_BUFFER_SHIFT);
    uint32_t off = grp->incremental ? grp->offsets[bid] : 0U;
    *out_bid = bid;
    *out_ptr = grp->slab + ((size_t)bid * (size_t)grp->buf_size) + (size_t)off;
}

void uring_pbuf_finish_cqe(struct UringPbufGroup grp[restrict static 1],
                           const struct K618UringCqe cqe[restrict static 1], uint16_t bid)
{
    if (grp->incremental && (cqe->flags & URING_CQE_F_BUF_MORE) != 0) {
        if (cqe->res > 0) {
            grp->offsets[bid] += (uint32_t)cqe->res;
        }
        return;
    }

    grp->offsets[bid] = 0;
    uint32_t idx = (uint32_t)grp->cached_tail & grp->mask;
    struct K618UringBuf *b = &grp->ring->bufs[idx];
    b->addr = (uint64_t)(uintptr_t)(grp->slab + ((size_t)bid * (size_t)grp->buf_size));
    b->len = grp->buf_size;
    b->bid = bid;
    grp->cached_tail = (uint16_t)(grp->cached_tail + 1U);
}

void uring_pbuf_commit(struct UringPbufGroup grp[restrict static 1])
{
    /* Pair with kernel smp_load_acquire(&br->tail) in io_uring/kbuf.c:202,258 */
    _Atomic uint16_t *tail_ptr = (_Atomic uint16_t *)(uintptr_t)&grp->ring->tail;
    atomic_store_explicit(tail_ptr, grp->cached_tail, memory_order_release);
}

uint32_t uring_sq_space_left(const struct Uring ring[restrict static 1])
{
    uint32_t head = atomic_load_explicit(ring->sq_head, memory_order_acquire);
    uint32_t in_use = ring->sq_tail_cached - head;
    return in_use >= ring->sq_entries ? 0U : (ring->sq_entries - in_use);
}

struct K618UringSqe *uring_get_sqe(struct Uring ring[restrict static 1])
{
    uint32_t next = ring->sq_tail_cached;
    if (__builtin_expect(next - ring->sq_head_cached >= ring->sq_entries, 0)) {
        ring->sq_head_cached = atomic_load_explicit(ring->sq_head, memory_order_acquire);
        if (next - ring->sq_head_cached >= ring->sq_entries) {
            return nullptr;
        }
    }
    struct K618UringSqe *sqe = &ring->sqes[next & ring->sq_mask];
    memset(sqe, 0, sizeof(*sqe));
    ring->sq_tail_cached = next + 1U;
    ring->sq_pending++;
    return sqe;
}

void uring_prep_nop(struct K618UringSqe sqe[restrict static 1], uint64_t user_data)
{
    sqe->opcode = URING_OP_NOP;
    sqe->user_data = user_data;
}

void uring_prep_recv(struct K618UringSqe sqe[restrict static 1], int fd, void *buf, uint32_t len,
                     uint32_t msg_flags, uint16_t ioprio, uint8_t sqe_flags, uint64_t user_data)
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

void uring_prep_recv_mshot(struct K618UringSqe sqe[restrict static 1], int fd, uint16_t bgid,
                           uint32_t msg_flags, uint16_t ioprio, uint8_t sqe_flags,
                           uint64_t user_data)
{
    sqe->opcode = URING_OP_RECV;
    sqe->flags = (uint8_t)(sqe_flags | URING_SQE_BUFFER_SELECT);
    sqe->ioprio = (uint16_t)(ioprio | URING_RECV_MULTISHOT);
    sqe->fd = fd;
    sqe->msg_flags = msg_flags;
    sqe->user_data = user_data;
    sqe->buf_group = bgid;
}

void uring_prep_send(struct K618UringSqe sqe[restrict static 1], int fd, const void *buf,
                     uint32_t len, uint32_t msg_flags, uint16_t ioprio, uint8_t sqe_flags,
                     uint64_t user_data)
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

void uring_prep_send_vec(struct K618UringSqe sqe[restrict static 1], int fd,
                         const struct iovec *iov, uint32_t nr_iov, uint32_t msg_flags,
                         uint8_t sqe_flags, uint64_t user_data)
{
    sqe->opcode = URING_OP_SEND;
    sqe->flags = sqe_flags;
    sqe->ioprio = URING_SEND_VECTORIZED;
    sqe->fd = fd;
    sqe->addr = (uint64_t)(uintptr_t)iov;
    sqe->len = nr_iov;
    sqe->msg_flags = msg_flags;
    sqe->user_data = user_data;
}

void uring_prep_setsockopt(struct K618UringSqe sqe[restrict static 1], int fd, int level,
                           int optname, const void *optval, uint32_t optlen, uint8_t sqe_flags,
                           uint64_t user_data)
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

void uring_prep_close(struct K618UringSqe sqe[restrict static 1], int fd, uint8_t sqe_flags,
                      uint64_t user_data)
{
    sqe->opcode = URING_OP_CLOSE;
    sqe->flags = sqe_flags;
    sqe->fd = fd;
    sqe->user_data = user_data;
}

void uring_prep_cancel_fd(struct K618UringSqe sqe[restrict static 1], int fd, uint32_t cancel_flags,
                          uint8_t sqe_flags, uint64_t user_data)
{
    sqe->opcode = URING_OP_ASYNC_CANCEL;
    sqe->flags = sqe_flags;
    sqe->fd = fd;
    sqe->cancel_flags = cancel_flags;
    sqe->user_data = user_data;
}

int uring_submit_and_wait(struct Uring ring[restrict static 1], uint32_t min_complete,
                          int64_t timeout_ns, uint32_t min_wait_usec)
{
    TracyCZoneN(zone, "uring_submit_and_wait", true);

    uint32_t to_submit = ring->sq_pending;
    if (to_submit == 0U && min_complete > 0U) {
        uint32_t cq_tail = atomic_load_explicit(ring->cq_tail, memory_order_acquire);
        if (cq_tail - ring->cq_head_cached >= min_complete) {
            TracyCZoneEnd(zone);
            return 0;
        }
    }

    uint32_t unsubmitted_base = ring->sq_tail_cached - to_submit;
    if (to_submit > 0U) {
        /* Pair with kernel smp_load_acquire(&rings->sq.tail) in io_uring.h:502 */
        atomic_store_explicit(ring->sq_tail, ring->sq_tail_cached, memory_order_release);
        ring->sq_pending = 0;
    }

    uint32_t flags = URING_ENTER_REGISTERED_RING;
    if (ring->has_no_iowait) {
        flags |= URING_ENTER_NO_IOWAIT;
    }

    bool need_getevents = min_complete > 0U;
    if (!need_getevents) {
        uint32_t sqf = atomic_load_explicit(ring->sq_flags, memory_order_relaxed);
        if ((sqf & (URING_SQ_TASKRUN | URING_SQ_CQ_OVERFLOW)) != 0U) {
            need_getevents = true;
        }
    }

    if (to_submit == 0U && !need_getevents) {
        TracyCZoneEnd(zone);
        return 0;
    }

    const void *argp = nullptr;
    size_t argsz = 0;
    bool use_min_wait = (min_complete > 1U && min_wait_usec > 0U);

    if (need_getevents) {
        flags |= URING_ENTER_GETEVENTS;
        if (min_complete > 0U && ring->has_reg_wait && (timeout_ns >= 0 || use_min_wait)) {
            /* Both EXT_ARG and EXT_ARG_REG MUST be set on Linux 6.18 (io_uring.c:3362). */
            flags |= URING_ENTER_EXT_ARG | URING_ENTER_EXT_ARG_REG;
            constexpr uint32_t slot = URING_WAIT_SLOT_DEADLINE;
            struct K618UringRegWait *w = &ring->wait_region[slot];
            if (timeout_ns >= 0) {
                if (timeout_ns >= 1'000'000'000LL) {
                    w->ts.tv_sec = timeout_ns / 1'000'000'000LL;
                    w->ts.tv_nsec = timeout_ns % 1'000'000'000LL;
                } else {
                    w->ts.tv_sec = 0;
                    w->ts.tv_nsec = timeout_ns;
                }
                w->flags = URING_REG_WAIT_TS;
            } else {
                w->ts.tv_sec = 0;
                w->ts.tv_nsec = 0;
                w->flags = 0;
            }
            w->min_wait_usec = use_min_wait ? min_wait_usec : 0U;
            w->sigmask = 0;
            w->sigmask_sz = 0;
            /* argp is BYTE OFFSET into wait_region (slot < 63 avoids 6.18 nospec bug). */
            argp = (const void *)(uintptr_t)((size_t)slot * sizeof(struct K618UringRegWait));
            argsz = sizeof(struct K618UringRegWait);
        }
    }

    long ret = sys_io_uring_enter(ring->ring_idx, to_submit, min_complete, flags, argp, argsz);
    ring->stat_enters++;

    uint32_t consumed = 0;
    if (to_submit > 0U) {
        if (__builtin_expect(ret == (long)to_submit, 1)) {
            consumed = to_submit;
            ring->sq_head_cached = unsubmitted_base + consumed;
            ring->stat_sqes_submitted += (uint64_t)consumed;
        } else {
            uint32_t new_head = atomic_load_explicit(ring->sq_head, memory_order_acquire);
            consumed = new_head - unsubmitted_base;
            ring->sq_head_cached = new_head;
            ring->stat_sqes_submitted += (uint64_t)consumed;
            ring->sq_pending = ring->sq_tail_cached - new_head;
        }
    }

    /*
     * Linux io_uring_enter returns `submitted ? submitted : ret`, masking -ETIME when
     * to_submit > 0. Surface -ETIME if all SQEs submitted and wait timed out short of min_needed.
     */
    if (to_submit > 0U && ret >= 0 && min_complete > 0U && timeout_ns >= 0 &&
        consumed == to_submit) {
        uint32_t cq_avail =
            atomic_load_explicit(ring->cq_tail, memory_order_acquire) - ring->cq_head_cached;
        uint32_t min_needed = use_min_wait ? 1U : min_complete;
        if (__builtin_expect(cq_avail < min_needed, 0)) {
            TracyCZoneEnd(zone);
            return -ETIME;
        }
    }

    TracyCZoneEnd(zone);
    return (int)ret;
}

uint32_t uring_reap_cqes(struct Uring ring[restrict static 1], uint32_t max_cqes,
                         struct K618UringCqe *restrict out)
{
    TracyCZoneN(zone, "uring_reap_cqes", true);
    /* Pair with kernel smp_store_release(&rings->cq.tail) in io_uring.h:444 */
    uint32_t tail = atomic_load_explicit(ring->cq_tail, memory_order_acquire);
    uint32_t head = ring->cq_head_cached;
    uint32_t avail = tail - head;
    if (avail == 0U) {
        TracyCZoneEnd(zone);
        return 0;
    }

    uint32_t count = avail < max_cqes ? avail : max_cqes;
    uint32_t idx = head & ring->cq_mask;
    uint32_t first = ring->cq_entries - idx;
    if (__builtin_expect(first >= count, 1)) {
        memcpy(out, &ring->cqes[idx], (size_t)count * sizeof(struct K618UringCqe));
    } else {
        memcpy(out, &ring->cqes[idx], (size_t)first * sizeof(struct K618UringCqe));
        memcpy(out + first, &ring->cqes[0], (size_t)(count - first) * sizeof(struct K618UringCqe));
    }

    head += count;
    ring->cq_head_cached = head;
    /* Pair with kernel READ_ONCE(rings->cq.head) in io_uring.c:194 */
    atomic_store_explicit(ring->cq_head, head, memory_order_release);
    ring->stat_cqes_reaped += count;
    TracyCZoneEnd(zone);
    return count;
}

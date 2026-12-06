/*
 * Raw Linux 6.18 io_uring engine — ZERO liburing dependency.
 *
 * Uses state-of-the-art Linux 6.18 primitives:
 *   - Blind IORING_REGISTER_QUERY (IO_URING_QUERY_OPCODES) capability verification
 *   - SINGLE_ISSUER | DEFER_TASKRUN | TASKRUN_FLAG | NO_SQARRAY | SUBMIT_ALL
 *     | CQSIZE | NO_MMAP | REGISTERED_FD_ONLY | R_DISABLED
 *   - User-backed IORING_REGISTER_MEM_REGION (REG_WAIT_ARG) + ENTER_EXT_ARG_REG
 *     + ENTER_NO_IOWAIT (respecting Linux 6.18's slot-63 nospec cap: slots 0..62)
 *   - User-backed IORING_REGISTER_PBUF_RING (IOU_PBUF_RING_INC + min_left)
 *   - Sparse fixed file table (IORING_REGISTER_FILES2) for long-lived netlink/signalfd
 *   - Single-syscall atomic IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS kTLS finalization
 *     chain via SOCKET_URING_OP_SETSOCKOPT
 */
#ifndef KETTLES_URING_H
#define KETTLES_URING_H

#include "c23_defs.h"
#include "uapi_618.h"

#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>

struct iovec;

/* Linux 6.18 io_get_ext_arg_reg() off-by-one nospec clamps slot 63 to 0 on 4KiB page. */
constexpr uint32_t URING_MAX_REG_WAIT_SLOTS = 63;

enum UringWaitSlot : uint32_t {
    URING_WAIT_SLOT_IDLE = 0,     /* infinite wait (ts disabled), NO_IOWAIT */
    URING_WAIT_SLOT_DEADLINE = 1, /* dynamic relative deadline + optional min_wait_usec */
};

struct UringCapabilities {
    uint32_t nr_request_opcodes;
    uint32_t nr_register_opcodes;
    uint64_t feature_flags;
    uint64_t ring_setup_flags;
    uint64_t enter_flags;
    uint64_t sqe_flags;
    uint32_t nr_query_opcodes;
};

struct UringPbufGroup {
    struct K618UringBufRing *ring;
    uint8_t *slab;
    uint32_t *offsets; /* running byte offset per bid for IOU_PBUF_RING_INC */
    size_t ring_bytes;
    size_t slab_bytes;
    uint32_t buf_size;
    uint32_t num_bufs;
    uint32_t mask;
    uint16_t bgid;
    uint16_t cached_tail;
    uint32_t min_left;
    bool incremental;
};

struct Uring {
    /* Registered ring index (0..15) when REGISTERED_FD_ONLY is active */
    alignas(KTLS_CACHE_LINE) uint32_t ring_idx;
    uint32_t sq_entries;
    uint32_t cq_entries;
    uint32_t sq_mask;
    uint32_t cq_mask;
    uint32_t sq_tail_cached;
    uint32_t sq_head_cached;
    uint32_t cq_head_cached;
    uint32_t sq_pending;
    uint32_t fixed_file_slots;

    /* Ring shared atomic pointers (offsets inside ring_mem) */
    _Atomic uint32_t *sq_head;
    _Atomic uint32_t *sq_tail;
    _Atomic uint32_t *sq_flags;
    _Atomic uint32_t *cq_head;
    _Atomic uint32_t *cq_tail;
    _Atomic uint32_t *cq_overflow;
    struct K618UringCqe *cqes;
    struct K618UringSqe *sqes;

    /* Backing anonymous mmap allocations (NO_MMAP + user REG_WAIT_ARG) */
    void *ring_mem;
    size_t ring_mem_size;
    void *sqe_mem;
    size_t sqe_mem_size;
    struct K618UringRegWait *wait_region;
    size_t wait_region_size;

    uint32_t features;
    bool registered_only;
    bool has_reg_wait;
    bool has_no_iowait;
    bool initialized;

    /* Accounting for verifiable telemetry */
    uint64_t stat_enters;
    uint64_t stat_sqes_submitted;
    uint64_t stat_cqes_reaped;
};

/*
 * Blind startup probe via IORING_REGISTER_QUERY (fd = -1U).
 * Returns 0 on success or negative errno (-EINVAL/-EOPNOTSUPP on pre-6.18).
 */
[[nodiscard]] int uring_query_capabilities(struct UringCapabilities out[restrict static 1]);

/*
 * Initialize a Linux 6.18 SINGLE_ISSUER | DEFER_TASKRUN | NO_SQARRAY | NO_MMAP
 * | REGISTERED_FD_ONLY | R_DISABLED ring with a user-backed REG_WAIT_ARG region
 * and optional sparse fixed-file table, then enable the ring.
 *
 * Returns 0 on success or negative errno.
 */
[[nodiscard]] int uring_init(struct Uring ring[restrict static 1], uint32_t sq_entries,
                             uint32_t cq_entries, uint32_t fixed_file_slots);

void uring_destroy(struct Uring ring[restrict static 1]);

/* Install a file descriptor into fixed file slot `slot` via IORING_REGISTER_FILES_UPDATE. */
[[nodiscard]] int uring_register_fixed_fd(struct Uring ring[restrict static 1], uint32_t slot,
                                          int fd);

/*
 * Register a user-backed provided buffer ring (compatible with REGISTERED_FD_ONLY).
 * When `incremental` is true, sets IOU_PBUF_RING_INC and Linux 6.18 `min_left`.
 */
[[nodiscard]] int uring_pbuf_init(struct Uring ring[restrict static 1],
                                  struct UringPbufGroup grp[restrict static 1], uint16_t bgid,
                                  uint32_t num_bufs, uint32_t buf_size, bool incremental,
                                  uint32_t min_left);

void uring_pbuf_destroy(struct Uring ring[restrict static 1],
                        struct UringPbufGroup grp[restrict static 1]);

/*
 * Resolve the payload pointer for a buffer-select CQE and replenish the buffer
 * immediately if !IORING_CQE_F_BUF_MORE (or advance running offset if incremental).
 * Caller MUST finish reading the returned slice before calling uring_pbuf_release_or_advance
 * when incremental == false; with incremental == true, caller reads `out_ptr[0..nbytes]`
 * and then calls uring_pbuf_finish_cqe().
 */
void uring_pbuf_cqe_slice(const struct UringPbufGroup grp[restrict static 1],
                          const struct K618UringCqe cqe[restrict static 1],
                          const uint8_t *out_ptr[restrict static 1],
                          uint16_t out_bid[restrict static 1]);

void uring_pbuf_finish_cqe(struct UringPbufGroup grp[restrict static 1],
                           const struct K618UringCqe cqe[restrict static 1], uint16_t bid);

/* Flush any buffered replenishments into the kernel-visible pbuf ring tail. */
void uring_pbuf_commit(struct UringPbufGroup grp[restrict static 1]);

/* Acquire next zeroed SQE slot, or nullptr if SQ ring is full. */
[[nodiscard]] struct K618UringSqe *uring_get_sqe(struct Uring ring[restrict static 1]);

/* Number of free SQE slots currently available without submitting. */
[[nodiscard]] uint32_t uring_sq_space_left(const struct Uring ring[restrict static 1]);

/* Typed SQE preparation helpers */
void uring_prep_nop(struct K618UringSqe sqe[restrict static 1], uint64_t user_data);

void uring_prep_recv(struct K618UringSqe sqe[restrict static 1], int fd, void *buf, uint32_t len,
                     uint32_t msg_flags, uint16_t ioprio, uint8_t sqe_flags, uint64_t user_data);

void uring_prep_recv_mshot(struct K618UringSqe sqe[restrict static 1], int fd, uint16_t bgid,
                           uint32_t msg_flags, uint16_t ioprio, uint8_t sqe_flags,
                           uint64_t user_data);

void uring_prep_send(struct K618UringSqe sqe[restrict static 1], int fd, const void *buf,
                     uint32_t len, uint32_t msg_flags, uint16_t ioprio, uint8_t sqe_flags,
                     uint64_t user_data);

void uring_prep_send_vec(struct K618UringSqe sqe[restrict static 1], int fd,
                         const struct iovec *iov, uint32_t nr_iov, uint32_t msg_flags,
                         uint8_t sqe_flags, uint64_t user_data);

void uring_prep_setsockopt(struct K618UringSqe sqe[restrict static 1], int fd, int level,
                           int optname, const void *optval, uint32_t optlen, uint8_t sqe_flags,
                           uint64_t user_data);

void uring_prep_close(struct K618UringSqe sqe[restrict static 1], int fd, uint8_t sqe_flags,
                      uint64_t user_data);

void uring_prep_cancel_fd(struct K618UringSqe sqe[restrict static 1], int fd, uint32_t cancel_flags,
                          uint8_t sqe_flags, uint64_t user_data);

/*
 * Submit queued SQEs and optionally wait for completions via the registered
 * wait region (`IORING_ENTER_EXT_ARG | IORING_ENTER_EXT_ARG_REG | IORING_ENTER_NO_IOWAIT`).
 *
 * - `min_complete == 0`: submit + flush local task_work without blocking.
 * - `timeout_ns < 0`: infinite wait (URING_WAIT_SLOT_IDLE).
 * - `timeout_ns >= 0`: relative wait deadline in nanoseconds (URING_WAIT_SLOT_DEADLINE),
 *   with optional `min_wait_usec` batch coalescing when `min_complete > 1`.
 *
 * Returns >= 0 on success (number of SQEs submitted), or negative errno (e.g. -ETIME, -EINTR).
 */
[[nodiscard]] int uring_submit_and_wait(struct Uring ring[restrict static 1], uint32_t min_complete,
                                        int64_t timeout_ns, uint32_t min_wait_usec);

/*
 * Peek up to `max_cqes` ready CQEs into `out` and advance cq_head with release ordering.
 * Returns number of CQEs reaped (0 .. max_cqes).
 */
[[nodiscard]] uint32_t uring_reap_cqes(struct Uring ring[restrict static 1], uint32_t max_cqes,
                                       struct K618UringCqe *restrict out);

#endif /* KETTLES_URING_H */

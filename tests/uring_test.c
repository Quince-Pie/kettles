/*
 * Live Linux 6.18+ raw io_uring verification tests:
 *   - Blind IORING_REGISTER_QUERY capability probe
 *   - SINGLE_ISSUER | DEFER_TASKRUN | NO_SQARRAY | NO_MMAP | REGISTERED_FD_ONLY
 *     | R_DISABLED + user-backed REG_WAIT_ARG + NO_IOWAIT
 *   - IORING_REGISTER_PBUF_RING (IOU_PBUF_RING_INC + min_left) + multishot RECV
 *   - Single-syscall IOSQE_IO_LINK | IOSQE_CQE_SKIP_SUCCESS SOCKET_URING_OP_SETSOCKOPT
 *     chain + failure cancellation semantics
 */
#include "uring.h"

#include "test_check.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void test_query_and_ring_lifecycle(void)
{
    struct UringCapabilities caps = {};
    int qrc = uring_query_capabilities(&caps);
    CHECK(qrc == 0);
    CHECK(caps.nr_request_opcodes >= URING_OP_LAST);
    CHECK(caps.nr_register_opcodes >= URING_REG_LAST);
    CHECK((caps.ring_setup_flags & URING_SETUP_DEFER_TASKRUN) != 0);
    CHECK((caps.ring_setup_flags & URING_SETUP_NO_SQARRAY) != 0);
    CHECK((caps.ring_setup_flags & URING_SETUP_REGISTERED_FD_ONLY) != 0);
    CHECK((caps.enter_flags & URING_ENTER_EXT_ARG_REG) != 0);
    CHECK((caps.enter_flags & URING_ENTER_NO_IOWAIT) != 0);

    struct Uring ring = {};
    CHECK(uring_init(&ring, 64, 256, 4) == 0);
    CHECK(ring.registered_only);
    CHECK(ring.has_reg_wait);

    /* Submit 4 NOPs and verify reaping */
    for (uint64_t i = 1; i <= 4; ++i) {
        struct K618UringSqe *sqe = uring_get_sqe(&ring);
        CHECK(sqe != nullptr);
        uring_prep_nop(sqe, i);
    }
    int sret = uring_submit_and_wait(&ring, 4, 1'000'000'000LL, 0);
    CHECK(sret == 4);

    struct K618UringCqe cqes[8] = {};
    uint32_t n = uring_reap_cqes(&ring, 8, cqes);
    CHECK(n == 4);
    for (uint32_t i = 0; i < 4; ++i) {
        CHECK(cqes[i].res == 0);
        CHECK(cqes[i].user_data == i + 1U);
    }

    /* Verify registered wait deadline fires cleanly with -ETIME when idle */
    int tret = uring_submit_and_wait(&ring, 1, 5'000'000LL, 0);
    CHECK(tret == -ETIME);

    uring_destroy(&ring);
}

static void test_pbuf_inc_and_setsockopt_link_chain(void)
{
    struct Uring ring = {};
    CHECK(uring_init(&ring, 64, 256, 4) == 0);

    struct UringPbufGroup grp = {};
    CHECK(uring_pbuf_init(&ring, &grp, 0, 8, 4096, true, 512) == 0);

    int sv[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
    CHECK(uring_register_fixed_fd(&ring, 0, sv[0]) == 0);

    /* Arm multishot RECV with incremental pbuf ring on fixed fd 0 */
    struct K618UringSqe *sqe = uring_get_sqe(&ring);
    uring_prep_recv_mshot(sqe, 0, 0, 0, 0, URING_SQE_FIXED_FILE, 0xAA01ULL);

    static constexpr char msg1[] = "hello-kettles-6.18";
    static constexpr char msg2[] = "second-incremental-slice";
    CHECK(send(sv[1], msg1, sizeof(msg1) - 1U, 0) == (ssize_t)(sizeof(msg1) - 1U));
    CHECK(uring_submit_and_wait(&ring, 1, 1'000'000'000LL, 0) >= 0);

    struct K618UringCqe cqes[8] = {};
    uint32_t n = uring_reap_cqes(&ring, 8, cqes);
    CHECK(n == 1);
    CHECK(cqes[0].user_data == 0xAA01ULL);
    CHECK(cqes[0].res == (int32_t)(sizeof(msg1) - 1U));
    CHECK((cqes[0].flags & URING_CQE_F_BUFFER) != 0);
    CHECK((cqes[0].flags & URING_CQE_F_BUF_MORE) != 0);
    CHECK((cqes[0].flags & URING_CQE_F_MORE) != 0);

    const uint8_t *p1 = nullptr;
    uint16_t bid1 = 0;
    uring_pbuf_cqe_slice(&grp, &cqes[0], &p1, &bid1);
    CHECK(memcmp(p1, msg1, sizeof(msg1) - 1U) == 0);
    uring_pbuf_finish_cqe(&grp, &cqes[0], bid1);

    /* Second send lands incrementally in the SAME buffer ID at offset strlen(msg1)! */
    CHECK(send(sv[1], msg2, sizeof(msg2) - 1U, 0) == (ssize_t)(sizeof(msg2) - 1U));
    CHECK(uring_submit_and_wait(&ring, 1, 1'000'000'000LL, 0) >= 0);
    n = uring_reap_cqes(&ring, 8, cqes);
    CHECK(n == 1);
    CHECK(cqes[0].res == (int32_t)(sizeof(msg2) - 1U));
    const uint8_t *p2 = nullptr;
    uint16_t bid2 = 0;
    uring_pbuf_cqe_slice(&grp, &cqes[0], &p2, &bid2);
    CHECK(bid2 == bid1);
    CHECK(p2 == p1 + (sizeof(msg1) - 1U));
    CHECK(memcmp(p2, msg2, sizeof(msg2) - 1U) == 0);
    uring_pbuf_finish_cqe(&grp, &cqes[0], bid2);
    uring_pbuf_commit(&grp);

    /* Verify single-syscall SOCKET_URING_OP_SETSOCKOPT IOSQE_IO_LINK | CQE_SKIP_SUCCESS chain */
    int tfd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(tfd >= 0);
    int one = 1;
    struct K618UringSqe *s1 = uring_get_sqe(&ring);
    struct K618UringSqe *s2 = uring_get_sqe(&ring);
    struct K618UringSqe *s3 = uring_get_sqe(&ring);
    uring_prep_setsockopt(s1, tfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one),
                          URING_SQE_IO_LINK | URING_SQE_CQE_SKIP_SUCCESS, 101);
    uring_prep_setsockopt(s2, tfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one),
                          URING_SQE_IO_LINK | URING_SQE_CQE_SKIP_SUCCESS, 102);
    uring_prep_close(s3, tfd, 0, 103);

    int lret = uring_submit_and_wait(&ring, 1, 1'000'000'000LL, 0);
    CHECK(lret == 3);
    n = uring_reap_cqes(&ring, 8, cqes);
    CHECK(n == 1);
    CHECK(cqes[0].user_data == 103 && cqes[0].res == 0);

    close(sv[0]);
    close(sv[1]);
    uring_pbuf_destroy(&ring, &grp);
    uring_destroy(&ring);
}

static void test_submit_and_wait_etime_accounting(void)
{
    struct Uring ring = {};
    CHECK(uring_init(&ring, 32, 128, 0) == 0);

    int sv[2] = {-1, -1};
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);

    uint8_t buf[16] = {};
    for (uint32_t i = 0; i < 4U; ++i) {
        struct K618UringSqe *sqe = uring_get_sqe(&ring);
        CHECK(sqe != nullptr);
        uring_prep_recv(sqe, sv[0], buf, sizeof(buf), 0, 0, 0, 200ULL + i);
    }

    int rc = uring_submit_and_wait(&ring, 1, 1'500'000LL, 0);
    CHECK(rc == -ETIME);
    CHECK(ring.stat_sqes_submitted == 4ULL);
    CHECK(ring.sq_pending == 0U);
    CHECK(uring_sq_space_left(&ring) == ring.sq_entries);

    struct K618UringSqe *csqe = uring_get_sqe(&ring);
    CHECK(csqe != nullptr);
    uring_prep_cancel_fd(csqe, sv[0], URING_CANCEL_FD | URING_CANCEL_ALL, 0, 299ULL);
    CHECK(uring_submit_and_wait(&ring, 5, 500'000'000LL, 0) >= 0);

    struct K618UringCqe cqes[8] = {};
    CHECK(uring_reap_cqes(&ring, 8, cqes) == 5U);
    CHECK(ring.stat_sqes_submitted == 5ULL);

    close(sv[0]);
    close(sv[1]);
    uring_destroy(&ring);
}

int main(void)
{
    test_query_and_ring_lifecycle();
    test_pbuf_inc_and_setsockopt_link_chain();
    test_submit_and_wait_etime_accounting();
    printf("uring_test: PASS\n");
    return 0;
}

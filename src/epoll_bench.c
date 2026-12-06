/*
 * Matched-semantics epoll + POSIX recv/send/setsockopt benchmark baseline.
 *
 * Uses the exact same TLS backend, exact same MSG_PEEK + MSG_TRUNC framing,
 * exact same kTLS TCP_ULP/TLS_TX/TLS_RX/TLS_RX_EXPECT_NO_PAD setup, and exact
 * same kTLS data-path verification as kettles_run_bench_uring(), counting every
 * syscall (epoll_ctl, epoll_wait, recv, send, setsockopt) so io_uring vs epoll
 * measurements are 100% fair and reproducible.
 */
#include "engine.h"
#include "tls_backend.h"
#include "uapi_618.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

constexpr size_t EP_BUF_CAP = 20'480;

[[nodiscard]] static inline int64_t ep_now_ns(void)
{
    struct timespec ts = {};
    (void)clock_gettime(CLOCK_MONOTONIC, &ts);
    return ((int64_t)ts.tv_sec * 1'000'000'000LL) + (int64_t)ts.tv_nsec;
}

[[nodiscard]] static int ep_create_listener(uint16_t out_port[restrict static 1])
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

[[nodiscard]] static int ep_create_pair(int lfd, uint16_t port, int out_cli[restrict static 1],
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
        if (sfd < 0 && errno != EAGAIN) {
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

[[nodiscard]] static bool ep_verify_ktls(int cfd, int sfd, uint32_t nbytes)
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
    if (send(cfd, send_buf, len, MSG_NOSIGNAL) != (ssize_t)len) {
        return false;
    }
    size_t got = 0;
    for (int tries = 0; tries < 2000 && got < len; ++tries) {
        ssize_t r = recv(sfd, recv_buf + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
        } else if (r < 0 && (errno == EAGAIN)) {
            continue;
        } else {
            return false;
        }
    }
    if (got != len || memcmp(send_buf, recv_buf, len) != 0) {
        return false;
    }
    if (send(sfd, recv_buf, len, MSG_NOSIGNAL) != (ssize_t)len) {
        return false;
    }
    memset(recv_buf, 0, len);
    got = 0;
    for (int tries = 0; tries < 2000 && got < len; ++tries) {
        ssize_t r = recv(cfd, recv_buf + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
        } else if (r < 0 && (errno == EAGAIN)) {
            continue;
        } else {
            return false;
        }
    }
    return got == len && memcmp(send_buf, recv_buf, len) == 0;
}

struct EpSlot {
    struct TlsBackendConn *tls_conn;
    uint8_t *rx_buf;
    uint8_t *tx_buf;
    int64_t start_ns;
    int fd;
    uint32_t tx_len;
    uint32_t tx_sent;
    enum TlsRole role;
    bool done;
    bool failed;
};

static int ep_step_slot(struct EpSlot s[restrict static 1],
                        const struct TlsBackendOps ops[restrict static 1], int epfd,
                        bool expect_no_pad, uint64_t syscalls[restrict static 1],
                        uint32_t out_cipher[restrict static 1])
{
    while (!s->done && !s->failed) {
        /* 1. Flush any pending TX first */
        while (s->tx_sent < s->tx_len) {
            ssize_t w = send(s->fd, s->tx_buf + s->tx_sent, s->tx_len - s->tx_sent, MSG_NOSIGNAL);
            (*syscalls)++;
            if (w > 0) {
                s->tx_sent += (uint32_t)w;
            } else if (w < 0 && (errno == EAGAIN)) {
                return 0;
            } else {
                s->failed = true;
                return -EIO;
            }
        }
        s->tx_len = 0;
        s->tx_sent = 0;

        /* 2. Peek any available RX bytes without consuming past Finished */
        ssize_t r = recv(s->fd, s->rx_buf, EP_BUF_CAP, MSG_PEEK | MSG_DONTWAIT);
        (*syscalls)++;
        size_t peek_len = 0;
        if (r > 0) {
            peek_len = (size_t)r;
        } else if (r == 0) {
            s->failed = true;
            return -ECONNRESET;
        } else if (errno != EAGAIN) {
            s->failed = true;
            return -errno;
        }

        struct TlsBuffer rx = {.data = s->rx_buf, .len = peek_len, .pos = 0, .cap = EP_BUF_CAP};
        struct TlsBuffer tx = {.data = s->tx_buf, .len = 0, .pos = 0, .cap = EP_BUF_CAP};
        struct TlsHandshakeResult res = {};
        enum TlsStepStatus st = ops->conn_step(s->tls_conn, &rx, &tx, &res);

        if (rx.pos > 0) {
            ssize_t dr = recv(s->fd, s->rx_buf, rx.pos, MSG_TRUNC | MSG_DONTWAIT);
            (*syscalls)++;
            if (dr != (ssize_t)rx.pos) {
                s->failed = true;
                return -EIO;
            }
        }
        s->tx_len = (uint32_t)tx.len;
        s->tx_sent = 0;

        if (st == TLS_STEP_ERROR) {
            s->failed = true;
            return -(int)(res.positive_errno != 0 ? res.positive_errno : EACCES);
        }

        if (st == TLS_STEP_COMPLETE) {
            /* Flush final flight (e.g. Client Finished) before installing kTLS */
            while (s->tx_sent < s->tx_len) {
                ssize_t w =
                    send(s->fd, s->tx_buf + s->tx_sent, s->tx_len - s->tx_sent, MSG_NOSIGNAL);
                (*syscalls)++;
                if (w > 0) {
                    s->tx_sent += (uint32_t)w;
                } else if (w < 0 && (errno == EAGAIN)) {
                    continue;
                } else {
                    s->failed = true;
                    return -EIO;
                }
            }

            /* Separate POSIX setsockopt calls (conventional baseline) */
            int rc = setsockopt(s->fd, K618_SOL_TCP, K618_TCP_ULP, "tls", 4);
            (*syscalls)++;
            if (rc == 0) {
                rc = setsockopt(s->fd, K618_SOL_TLS, KTLS_OPT_TX, &res.tx_blob.u, res.tx_blob.len);
                (*syscalls)++;
            }
            if (rc == 0) {
                rc = setsockopt(s->fd, K618_SOL_TLS, KTLS_OPT_RX, &res.rx_blob.u, res.rx_blob.len);
                (*syscalls)++;
            }
            if (rc == 0 && expect_no_pad) {
                uint32_t one = 1U;
                rc = setsockopt(s->fd, K618_SOL_TLS, KTLS_OPT_RX_EXPECT_NO_PAD, &one, sizeof(one));
                (*syscalls)++;
            }
            kdf_wipe_blob(&res.tx_blob);
            kdf_wipe_blob(&res.rx_blob);

            (void)epoll_ctl(epfd, EPOLL_CTL_DEL, s->fd, nullptr);
            (*syscalls)++;

            if (rc != 0) {
                s->failed = true;
                return -errno;
            }

            *out_cipher = res.cipher_suite;
            s->done = true;
            return 0;
        }

        if (s->tx_len > 0) {
            continue; /* flush newly generated flight right away */
        }
        if (rx.pos == 0) {
            return 0; /* wait for epoll_wait readability */
        }
    }
    return 0;
}

int kettles_run_bench_epoll(const struct KettlesConfig cfg[restrict static 1],
                            struct KettlesBenchReport out[restrict static 1])
{
    *out = (struct KettlesBenchReport){};
    const struct TlsBackendOps *ops = kettles_tls_backend_ops();
    out->backend_name = ops->name;
    out->reactor_name = "epoll_posix";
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

    struct TlsBackendConfig tcfg = {};
    kettles_config_to_tls_cfg(cfg, &tcfg);
    struct TlsBackendCtx *tctx = nullptr;
    int rc = ops->ctx_create(&tcfg, &tctx);
    if (rc != 0) {
        return rc;
    }

    int epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        ops->ctx_destroy(tctx);
        return -errno;
    }

    uint16_t port = 0;
    int lfd = ep_create_listener(&port);
    if (lfd < 0) {
        close(epfd);
        ops->ctx_destroy(tctx);
        return lfd;
    }

    struct EpSlot *slots = calloc(max_slots, sizeof(struct EpSlot));
    uint8_t *slab = aligned_alloc(KTLS_PAGE_SIZE, (size_t)max_slots * (EP_BUF_CAP * 2U));
    uint64_t *latencies = calloc(total_iters, sizeof(uint64_t));
    if (slots == nullptr || slab == nullptr || latencies == nullptr) {
        free(slots);
        if (slab != nullptr) {
            free_aligned_sized(slab, KTLS_PAGE_SIZE, (size_t)max_slots * (EP_BUF_CAP * 2U));
        }
        free(latencies);
        close(lfd);
        close(epfd);
        ops->ctx_destroy(tctx);
        return -ENOMEM;
    }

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

    uint64_t syscalls = 0;
    uint32_t launched = 0;
    uint32_t done_pairs = 0;
    bool all_ktls_ok = true;
    int64_t hs_elapsed_ns = 0;

    while (done_pairs < total_iters) {
        uint32_t batch = total_iters - launched;
        if (batch > conc) {
            batch = conc;
        }
        uint32_t nslots = batch * 2U;

        for (uint32_t b = 0; b < batch; ++b) {
            int cfd = -1;
            int sfd = -1;
            rc = ep_create_pair(lfd, port, &cfd, &sfd);
            if (rc != 0) {
                for (uint32_t k = 0; k < b * 2U; ++k) {
                    close(slots[k].fd);
                }
                goto out_done;
            }
            size_t base_idx = (size_t)b * 2U;
            slots[base_idx] = (struct EpSlot){
                .rx_buf = slab + (base_idx * EP_BUF_CAP * 2U),
                .tx_buf = slab + (base_idx * EP_BUF_CAP * 2U) + EP_BUF_CAP,
                .fd = cfd,
                .role = TLS_ROLE_CLIENT,
            };
            slots[base_idx + 1U] = (struct EpSlot){
                .rx_buf = slab + ((base_idx + 1U) * EP_BUF_CAP * 2U),
                .tx_buf = slab + ((base_idx + 1U) * EP_BUF_CAP * 2U) + EP_BUF_CAP,
                .fd = sfd,
                .role = TLS_ROLE_SERVER,
            };
        }

        struct epoll_event events[128] = {};
        int64_t batch_t0 = ep_now_ns();
        uint32_t active = nslots;
        /* Launch all batch pairs concurrently (register all fds before event loop) */
        for (uint32_t i = 0; i < nslots; ++i) {
            if ((i & 1U) == 0U) {
                int64_t t0 = ep_now_ns();
                slots[i].start_ns = t0;
                slots[i + 1U].start_ns = t0;
            }
            struct TlsHandshakeParams hp = {
                .role = slots[i].role,
                .auth_mode = slots[i].role == TLS_ROLE_CLIENT ? cli_auth : srv_auth,
                .peername = slots[i].role == TLS_ROLE_CLIENT ? cfg->bench_peername : nullptr,
                .psks = cli_auth == HS_AUTH_PSK ? &bench_psk : nullptr,
                .num_psks = cli_auth == HS_AUTH_PSK ? 1U : 0U,
            };
            rc = ops->conn_create(tctx, &hp, &slots[i].tls_conn);
            if (rc != 0) {
                goto out_cleanup_batch;
            }
            struct epoll_event ev = {
                .events = EPOLLIN | EPOLLRDHUP,
                .data = {.u32 = i},
            };
            (void)epoll_ctl(epfd, EPOLL_CTL_ADD, slots[i].fd, &ev);
            syscalls++;
        }
        for (uint32_t i = 0; i < nslots; i += 2U) {
            rc = ep_step_slot(&slots[i], ops, epfd, cfg->expect_no_pad, &syscalls,
                              &out->cipher_suite);
            if (rc != 0) {
                goto out_cleanup_batch;
            }
            if (slots[i].done) {
                active--;
                if (slots[i ^ 1U].done) {
                    int64_t dt = ep_now_ns() - slots[i].start_ns;
                    latencies[done_pairs++] = dt > 0 ? (uint64_t)dt : 0ULL;
                }
            }
        }
        launched += batch;

        while (active > 0) {
            int n = epoll_wait(epfd, events, 128, 5000);
            syscalls++;
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                rc = -errno;
                break;
            }
            if (n == 0) {
                rc = -ETIMEDOUT;
                break;
            }
            for (int e = 0; e < n; ++e) {
                uint32_t idx = events[e].data.u32;
                if (idx >= nslots || slots[idx].done || slots[idx].failed) {
                    continue;
                }
                rc = ep_step_slot(&slots[idx], ops, epfd, cfg->expect_no_pad, &syscalls,
                                  &out->cipher_suite);
                if (rc != 0) {
                    break;
                }
                if (slots[idx].done) {
                    active--;
                    if (slots[idx ^ 1U].done) {
                        int64_t dt = ep_now_ns() - slots[idx].start_ns;
                        latencies[done_pairs++] = dt > 0 ? (uint64_t)dt : 0ULL;
                    }
                }
            }
            if (rc != 0) {
                break;
            }
        }
        hs_elapsed_ns += ep_now_ns() - batch_t0;

    out_cleanup_batch:
        for (uint32_t b = 0; b < batch; ++b) {
            size_t base_idx = (size_t)b * 2U;
            int cfd = slots[base_idx].fd;
            int sfd = slots[base_idx + 1U].fd;
            if (rc == 0 && slots[base_idx].done && slots[base_idx + 1U].done) {
                if (!ep_verify_ktls(cfd, sfd, cfg->bench_verify_bytes)) {
                    all_ktls_ok = false;
                }
            } else {
                all_ktls_ok = false;
            }
            if (slots[base_idx].tls_conn != nullptr) {
                ops->conn_destroy(slots[base_idx].tls_conn);
                slots[base_idx].tls_conn = nullptr;
            }
            if (slots[base_idx + 1U].tls_conn != nullptr) {
                ops->conn_destroy(slots[base_idx + 1U].tls_conn);
                slots[base_idx + 1U].tls_conn = nullptr;
            }
            if (cfd >= 0) {
                close(cfd);
            }
            if (sfd >= 0) {
                close(sfd);
            }
        }
        if (rc != 0) {
            break;
        }
    }

out_done:
    out->iters_completed = done_pairs;
    out->elapsed_ms = (double)hs_elapsed_ns / 1'000'000.0;
    out->handshakes_per_sec =
        out->elapsed_ms > 0.0 ? ((double)done_pairs * 1000.0) / out->elapsed_ms : 0.0;
    out->total_syscalls = syscalls;
    out->ktls_verified = all_ktls_ok && (done_pairs == total_iters);
    kettles_compute_latency_stats(done_pairs, latencies, out);
    kettles_read_proc_mem_kb(&out->vm_rss_kb, &out->vm_hwm_kb);

    free_sized(latencies, total_iters * sizeof(uint64_t));
    memset_explicit(slab, 0, (size_t)max_slots * (EP_BUF_CAP * 2U));
    free_aligned_sized(slab, KTLS_PAGE_SIZE, (size_t)max_slots * (EP_BUF_CAP * 2U));
    free_sized(slots, max_slots * sizeof(struct EpSlot));
    close(lfd);
    close(epfd);
    ops->ctx_destroy(tctx);
    return rc;
}

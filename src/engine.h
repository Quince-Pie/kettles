/*
 * Kettles Linux 6.18 io_uring kTLS Handshake Engine & Verifiable Benchmark Suite.
 */
#ifndef KETTLES_ENGINE_H
#define KETTLES_ENGINE_H

#include "c23_defs.h"
#include "config.h"

#include <stdint.h>

struct KettlesBenchReport {
    const char *backend_name;
    const char *reactor_name;
    const char *auth_name;
    uint32_t iters_completed;
    uint32_t concurrency;
    uint32_t cipher_suite;
    double elapsed_ms;
    double handshakes_per_sec;
    double p50_us;
    double p95_us;
    double p99_us;
    double p999_us;
    double mean_us;
    uint64_t total_syscalls;
    uint64_t total_sqes;
    uint64_t total_cqes;
    uint64_t vm_rss_kb;
    uint64_t vm_hwm_kb;
    bool ktls_verified;
    bool expect_no_pad;
};

/*
 * Run the production Linux 6.18 kernel net/handshake kTLS daemon using our
 * raw io_uring reactor (handling real NFSv4 client & NFSD server handshakes).
 * Runs until SIGINT or SIGTERM; reloads configuration on SIGHUP.
 * Returns 0 on clean exit or negative errno.
 */
[[nodiscard]] int kettles_run_daemon(const struct KettlesConfig cfg[restrict static 1]);

/*
 * Run verifiable loopback TLS 1.3 + Linux 6.18 kTLS handshake benchmark using
 * the raw io_uring reactor (with atomic 8-SQE SOCKET_URING_OP_SETSOCKOPT chain
 * + kernel-encrypted application data verification on every socket).
 * Returns 0 on success or negative errno.
 */
[[nodiscard]] int kettles_run_bench_uring(const struct KettlesConfig cfg[restrict static 1],
                                          struct KettlesBenchReport out[restrict static 1]);

/*
 * Matched-semantics epoll + POSIX recv/send/setsockopt benchmark baseline
 * using the exact same TLS backend, concurrency, and kTLS data verification.
 */
[[nodiscard]] int kettles_run_bench_epoll(const struct KettlesConfig cfg[restrict static 1],
                                          struct KettlesBenchReport out[restrict static 1]);

/* Read current process VmRSS and VmHWM (in KiB) from /proc/self/status. */
void kettles_read_proc_mem_kb(uint64_t rss_kb[restrict static 1],
                              uint64_t hwm_kb[restrict static 1]);

/* Compute latency percentiles in microseconds from sorted nanosecond samples. */
void kettles_compute_latency_stats(size_t n, uint64_t *restrict samples_ns,
                                   struct KettlesBenchReport out[restrict static 1]);

#endif /* KETTLES_ENGINE_H */

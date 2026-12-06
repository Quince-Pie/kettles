#ifndef KETTLES_CONFIG_H
#define KETTLES_CONFIG_H

#include "c23_defs.h"
#include "tls_backend.h"

#include <stddef.h>
#include <stdint.h>

constexpr size_t KETTLES_PATH_MAX = 512;

enum KettlesRunMode : uint8_t {
    KETTLES_MODE_DAEMON = 0,
    KETTLES_MODE_PROBE = 1,
    KETTLES_MODE_BENCH = 2,
};

enum KettlesReactorKind : uint8_t {
    KETTLES_REACTOR_URING = 0,
    KETTLES_REACTOR_EPOLL = 1,
};

enum KettlesBenchAuth : uint8_t {
    KETTLES_BENCH_TLS = 0,  /* server-auth X.509 (xprtsec=tls) */
    KETTLES_BENCH_MTLS = 1, /* mutual X.509 (xprtsec=mtls) */
    KETTLES_BENCH_PSK = 2,  /* TLS 1.3 external PSK */
};

struct KettlesConfig {
    enum KettlesRunMode mode;
    enum KettlesReactorKind reactor;
    enum KettlesBenchAuth bench_auth;

    char config_path[KETTLES_PATH_MAX];
    char client_truststore[KETTLES_PATH_MAX];
    char client_cert[KETTLES_PATH_MAX];
    char client_privkey[KETTLES_PATH_MAX];
    char client_crl[KETTLES_PATH_MAX];
    char server_truststore[KETTLES_PATH_MAX];
    char server_cert[KETTLES_PATH_MAX];
    char server_privkey[KETTLES_PATH_MAX];
    char server_crl[KETTLES_PATH_MAX];
    char bench_peername[256];

    uint32_t max_conns;
    uint32_t default_timeout_ms;
    uint32_t min_wait_usec;
    uint32_t bench_iters;
    uint32_t bench_concurrency;
    uint32_t bench_verify_bytes;
    uint8_t log_level;
    bool expect_no_pad;
    bool require_alpn_sunrpc;
    bool log_stderr;
};

void kettles_config_init_defaults(struct KettlesConfig cfg[restrict static 1]);

/* Load INI-style config file ([debug], [authenticate.client], [authenticate.server], [engine]). */
[[nodiscard]] int kettles_config_load_file(const char *path,
                                           struct KettlesConfig cfg[restrict static 1]);

/* Populate TlsBackendConfig view pointing into cfg's string buffers. */
void kettles_config_to_tls_cfg(const struct KettlesConfig cfg[restrict static 1],
                               struct TlsBackendConfig out[restrict static 1]);

#endif /* KETTLES_CONFIG_H */

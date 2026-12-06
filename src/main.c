#include "config.h"
#include "engine.h"
#include "genl.h"
#include "tls_backend.h"
#include "uring.h"

#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "kettles — C23 Linux 6.18 raw io_uring kTLS handshake engine for NFSv4 (RFC 9289)\n"
            "TLS backend compiled in: %s (external PSK: %s)\n\n"
            "Usage: %s [options]\n"
            "  -c, --config PATH          Load INI configuration file\n"
            "  -P, --probe                Probe Linux 6.18 io_uring + handshake genl capabilities\n"
            "  -B, --bench                Run verifiable loopback kTLS handshake benchmark\n"
            "      --engine uring|epoll   Reactor for --bench (default: uring)\n"
            "      --auth tls|mtls|psk    Auth mode for --bench (default: tls)\n"
            "      --iters N              Number of handshake pairs for --bench (default: 200)\n"
            "      --concurrency C        Concurrent pairs per batch (default: 1)\n"
            "      --verify-bytes N       kTLS round-trip verification payload (default: 256)\n"
            "      --peername HOST        Expected peer hostname/IP for --bench (default: "
            "localhost)\n"
            "      --client-truststore P  Client CA bundle PEM\n"
            "      --client-cert P        Client certificate PEM\n"
            "      --client-key P         Client private key PEM\n"
            "      --server-truststore P  Server CA bundle PEM (for mTLS)\n"
            "      --server-cert P        Server certificate PEM\n"
            "      --server-key P         Server private key PEM\n"
            "      --max-conns N          Max concurrent handshakes (default: 128)\n"
            "      --timeout-ms N         Default handshake timeout ms (default: 10000)\n"
            "      --min-wait-usec N      io_uring min_wait_usec coalescing (default: 0)\n"
            "      --no-expect-no-pad     Disable TLS_RX_EXPECT_NO_PAD optimization\n"
            "      --no-alpn              Disable strict RFC 9289 ALPN 'sunrpc' enforcement\n"
            "  -v, --verbose              Increase log verbosity\n"
            "  -h, --help                 Show this help\n",
            kettles_tls_backend_ops()->name,
            kettles_tls_backend_ops()->supports_external_psk ? "yes" : "no", prog);
}

static void copy_opt(char *dst, size_t cap, const char *src)
{
    size_t n = strlen(src);
    if (n >= cap) {
        n = cap - 1U;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static int run_probe(void)
{
    const struct TlsBackendOps *ops = kettles_tls_backend_ops();
    struct UringCapabilities caps = {};
    int qrc = uring_query_capabilities(&caps);

    struct GenlHandshakeFamily fam = {};
    int grc = genl_resolve_handshake_family(&fam);

    printf("{\"backend\":\"%s\",\"external_psk\":%s,\"uring_query_rc\":%d,", ops->name,
           ops->supports_external_psk ? "true" : "false", qrc);
    if (qrc == 0) {
        printf("\"nr_opcodes\":%u,\"nr_reg_opcodes\":%u,\"features\":\"0x%" PRIx64
               "\",\"setup_flags\":\"0x%" PRIx64 "\",\"enter_flags\":\"0x%" PRIx64 "\",",
               caps.nr_request_opcodes, caps.nr_register_opcodes, caps.feature_flags,
               caps.ring_setup_flags, caps.enter_flags);
    }
    printf("\"genl_handshake_rc\":%d", grc);
    if (grc == 0) {
        printf(",\"handshake_family_id\":%u,\"tlshd_mcgrp_id\":%u", fam.family_id,
               fam.tlshd_mcgrp_id);
    }
    printf("}\n");
    return 0;
}

static void print_bench_json(const struct KettlesBenchReport r[restrict static 1])
{
    double syscalls_per_hs =
        r->iters_completed > 0 ? (double)r->total_syscalls / (double)r->iters_completed : 0.0;
    printf("{\"backend\":\"%s\",\"reactor\":\"%s\",\"auth\":\"%s\",\"expect_no_pad\":%s,"
           "\"iters\":%u,\"concurrency\":%u,\"cipher\":\"0x%04x\",\"ktls_verified\":%s,"
           "\"elapsed_ms\":%.3f,\"handshakes_per_sec\":%.2f,"
           "\"mean_us\":%.2f,\"p50_us\":%.2f,\"p95_us\":%.2f,\"p99_us\":%.2f,\"p999_us\":%.2f,"
           "\"total_syscalls\":%" PRIu64 ",\"syscalls_per_hs\":%.2f,"
           "\"total_sqes\":%" PRIu64 ",\"total_cqes\":%" PRIu64 ","
           "\"vm_rss_kb\":%" PRIu64 ",\"vm_hwm_kb\":%" PRIu64 "}\n",
           r->backend_name, r->reactor_name, r->auth_name, r->expect_no_pad ? "true" : "false",
           r->iters_completed, r->concurrency, r->cipher_suite, r->ktls_verified ? "true" : "false",
           r->elapsed_ms, r->handshakes_per_sec, r->mean_us, r->p50_us, r->p95_us, r->p99_us,
           r->p999_us, r->total_syscalls, syscalls_per_hs, r->total_sqes, r->total_cqes,
           r->vm_rss_kb, r->vm_hwm_kb);
}

enum LongOpt : int {
    OPT_ENGINE = 1000,
    OPT_AUTH,
    OPT_ITERS,
    OPT_CONCURRENCY,
    OPT_VERIFY_BYTES,
    OPT_PEERNAME,
    OPT_CLIENT_TRUST,
    OPT_CLIENT_CERT,
    OPT_CLIENT_KEY,
    OPT_SERVER_TRUST,
    OPT_SERVER_CERT,
    OPT_SERVER_KEY,
    OPT_MAX_CONNS,
    OPT_TIMEOUT_MS,
    OPT_MIN_WAIT,
    OPT_NO_EXPECT_NO_PAD,
    OPT_NO_ALPN,
};

int main(int argc, char **argv)
{
    struct KettlesConfig cfg = {};
    kettles_config_init_defaults(&cfg);

    static const struct option long_opts[] = {
        {"config", required_argument, nullptr, 'c'},
        {"probe", no_argument, nullptr, 'P'},
        {"bench", no_argument, nullptr, 'B'},
        {"engine", required_argument, nullptr, OPT_ENGINE},
        {"auth", required_argument, nullptr, OPT_AUTH},
        {"iters", required_argument, nullptr, OPT_ITERS},
        {"concurrency", required_argument, nullptr, OPT_CONCURRENCY},
        {"verify-bytes", required_argument, nullptr, OPT_VERIFY_BYTES},
        {"peername", required_argument, nullptr, OPT_PEERNAME},
        {"client-truststore", required_argument, nullptr, OPT_CLIENT_TRUST},
        {"client-cert", required_argument, nullptr, OPT_CLIENT_CERT},
        {"client-key", required_argument, nullptr, OPT_CLIENT_KEY},
        {"server-truststore", required_argument, nullptr, OPT_SERVER_TRUST},
        {"server-cert", required_argument, nullptr, OPT_SERVER_CERT},
        {"server-key", required_argument, nullptr, OPT_SERVER_KEY},
        {"max-conns", required_argument, nullptr, OPT_MAX_CONNS},
        {"timeout-ms", required_argument, nullptr, OPT_TIMEOUT_MS},
        {"min-wait-usec", required_argument, nullptr, OPT_MIN_WAIT},
        {"no-expect-no-pad", no_argument, nullptr, OPT_NO_EXPECT_NO_PAD},
        {"no-alpn", no_argument, nullptr, OPT_NO_ALPN},
        {"verbose", no_argument, nullptr, 'v'},
        {"help", no_argument, nullptr, 'h'},
        {nullptr, 0, nullptr, 0},
    };

    int opt = 0;
    while ((opt = getopt_long(argc, argv, "c:PBvh", long_opts, nullptr)) != -1) {
        switch (opt) {
        case 'c':
            copy_opt(cfg.config_path, sizeof(cfg.config_path), optarg);
            if (kettles_config_load_file(cfg.config_path, &cfg) != 0) {
                fprintf(stderr, "kettles: failed to read config '%s'\n", cfg.config_path);
                return EXIT_FAILURE;
            }
            break;
        case 'P':
            cfg.mode = KETTLES_MODE_PROBE;
            break;
        case 'B':
            cfg.mode = KETTLES_MODE_BENCH;
            break;
        case OPT_ENGINE:
            if (strcmp(optarg, "uring") == 0) {
                cfg.reactor = KETTLES_REACTOR_URING;
            } else if (strcmp(optarg, "epoll") == 0) {
                cfg.reactor = KETTLES_REACTOR_EPOLL;
            } else {
                fprintf(stderr, "kettles: unknown engine '%s'\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        case OPT_AUTH:
            if (strcmp(optarg, "tls") == 0) {
                cfg.bench_auth = KETTLES_BENCH_TLS;
            } else if (strcmp(optarg, "mtls") == 0) {
                cfg.bench_auth = KETTLES_BENCH_MTLS;
            } else if (strcmp(optarg, "psk") == 0) {
                cfg.bench_auth = KETTLES_BENCH_PSK;
            } else {
                fprintf(stderr, "kettles: unknown auth '%s'\n", optarg);
                return EXIT_FAILURE;
            }
            break;
        case OPT_ITERS:
            cfg.bench_iters = (uint32_t)strtoul(optarg, nullptr, 10);
            break;
        case OPT_CONCURRENCY:
            cfg.bench_concurrency = (uint32_t)strtoul(optarg, nullptr, 10);
            break;
        case OPT_VERIFY_BYTES:
            cfg.bench_verify_bytes = (uint32_t)strtoul(optarg, nullptr, 10);
            break;
        case OPT_PEERNAME:
            copy_opt(cfg.bench_peername, sizeof(cfg.bench_peername), optarg);
            break;
        case OPT_CLIENT_TRUST:
            copy_opt(cfg.client_truststore, sizeof(cfg.client_truststore), optarg);
            break;
        case OPT_CLIENT_CERT:
            copy_opt(cfg.client_cert, sizeof(cfg.client_cert), optarg);
            break;
        case OPT_CLIENT_KEY:
            copy_opt(cfg.client_privkey, sizeof(cfg.client_privkey), optarg);
            break;
        case OPT_SERVER_TRUST:
            copy_opt(cfg.server_truststore, sizeof(cfg.server_truststore), optarg);
            break;
        case OPT_SERVER_CERT:
            copy_opt(cfg.server_cert, sizeof(cfg.server_cert), optarg);
            break;
        case OPT_SERVER_KEY:
            copy_opt(cfg.server_privkey, sizeof(cfg.server_privkey), optarg);
            break;
        case OPT_MAX_CONNS:
            cfg.max_conns = (uint32_t)strtoul(optarg, nullptr, 10);
            break;
        case OPT_TIMEOUT_MS:
            cfg.default_timeout_ms = (uint32_t)strtoul(optarg, nullptr, 10);
            break;
        case OPT_MIN_WAIT:
            cfg.min_wait_usec = (uint32_t)strtoul(optarg, nullptr, 10);
            break;
        case OPT_NO_EXPECT_NO_PAD:
            cfg.expect_no_pad = false;
            break;
        case OPT_NO_ALPN:
            cfg.require_alpn_sunrpc = false;
            break;
        case 'v':
            cfg.log_level++;
            break;
        case 'h':
            print_usage(argv[0]);
            return EXIT_SUCCESS;
        default:
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (cfg.mode == KETTLES_MODE_PROBE) {
        return run_probe() == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (cfg.mode == KETTLES_MODE_BENCH) {
        struct KettlesBenchReport rep = {};
        int rc = (cfg.reactor == KETTLES_REACTOR_EPOLL) ? kettles_run_bench_epoll(&cfg, &rep)
                                                        : kettles_run_bench_uring(&cfg, &rep);
        if (rc != 0) {
            fprintf(stderr, "kettles bench failed (%s/%s): %s\n", kettles_tls_backend_ops()->name,
                    cfg.reactor == KETTLES_REACTOR_EPOLL ? "epoll" : "uring", strerror(-rc));
            return EXIT_FAILURE;
        }
        print_bench_json(&rep);
        return rep.ktls_verified ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    int rc = kettles_run_daemon(&cfg);
    return rc == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

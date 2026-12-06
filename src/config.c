#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void kettles_config_init_defaults(struct KettlesConfig cfg[restrict static 1])
{
    *cfg = (struct KettlesConfig){
        .mode = KETTLES_MODE_DAEMON,
        .reactor = KETTLES_REACTOR_URING,
        .bench_auth = KETTLES_BENCH_TLS,
        .max_conns = 128,
        .default_timeout_ms = 10'000,
        .min_wait_usec = 0,
        .bench_iters = 200,
        .bench_concurrency = 1,
        .bench_verify_bytes = 256,
        .log_level = 1,
        .expect_no_pad = true,
        .require_alpn_sunrpc = true,
        .log_stderr = true,
    };
    memcpy(cfg->bench_peername, "localhost", sizeof("localhost"));
}

static bool is_ascii_space(char ch)
{
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '\v' || ch == '\f';
}

static char *trim_inplace(char *s)
{
    while (*s != '\0' && is_ascii_space(*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && is_ascii_space(s[len - 1U])) {
        s[--len] = '\0';
    }
    return s;
}

static void copy_str_field(char *dst, size_t dst_cap, const char *src)
{
    size_t n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1U;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static bool parse_bool_val(const char *val)
{
    return strcmp(val, "1") == 0 || strcmp(val, "true") == 0 || strcmp(val, "yes") == 0 ||
           strcmp(val, "on") == 0;
}

enum IniSection : uint8_t {
    SEC_NONE = 0,
    SEC_DEBUG = 1,
    SEC_CLIENT = 2,
    SEC_SERVER = 3,
    SEC_ENGINE = 4,
};

int kettles_config_load_file(const char *path, struct KettlesConfig cfg[restrict static 1])
{
    if (path == nullptr || path[0] == '\0') {
        return -EINVAL;
    }
    FILE *fp = fopen(path, "r");
    if (fp == nullptr) {
        return -errno;
    }

    enum IniSection sec = SEC_NONE;
    char line[1024] = {};

    while (fgets(line, (int)sizeof(line), fp) != nullptr) {
        char *s = trim_inplace(line);
        if (s[0] == '\0' || s[0] == '#' || s[0] == ';') {
            continue;
        }
        if (s[0] == '[') {
            char *rb = strchr(s, ']');
            if (rb == nullptr) {
                continue;
            }
            *rb = '\0';
            char *name = trim_inplace(s + 1);
            if (strcmp(name, "debug") == 0) {
                sec = SEC_DEBUG;
            } else if (strcmp(name, "authenticate.client") == 0 || strcmp(name, "client") == 0) {
                sec = SEC_CLIENT;
            } else if (strcmp(name, "authenticate.server") == 0 || strcmp(name, "server") == 0) {
                sec = SEC_SERVER;
            } else if (strcmp(name, "engine") == 0) {
                sec = SEC_ENGINE;
            } else {
                sec = SEC_NONE;
            }
            continue;
        }

        char *eq = strchr(s, '=');
        if (eq == nullptr) {
            continue;
        }
        *eq = '\0';
        char *key = trim_inplace(s);
        char *val = trim_inplace(eq + 1);

        if (sec == SEC_DEBUG) {
            if (strcmp(key, "loglevel") == 0) {
                cfg->log_level = (uint8_t)strtoul(val, nullptr, 10);
            }
        } else if (sec == SEC_CLIENT) {
            if (strcmp(key, "x509.truststore") == 0) {
                copy_str_field(cfg->client_truststore, sizeof(cfg->client_truststore), val);
            } else if (strcmp(key, "x509.certificate") == 0) {
                copy_str_field(cfg->client_cert, sizeof(cfg->client_cert), val);
            } else if (strcmp(key, "x509.private_key") == 0) {
                copy_str_field(cfg->client_privkey, sizeof(cfg->client_privkey), val);
            } else if (strcmp(key, "x509.crl") == 0) {
                copy_str_field(cfg->client_crl, sizeof(cfg->client_crl), val);
            }
        } else if (sec == SEC_SERVER) {
            if (strcmp(key, "x509.truststore") == 0) {
                copy_str_field(cfg->server_truststore, sizeof(cfg->server_truststore), val);
            } else if (strcmp(key, "x509.certificate") == 0) {
                copy_str_field(cfg->server_cert, sizeof(cfg->server_cert), val);
            } else if (strcmp(key, "x509.private_key") == 0) {
                copy_str_field(cfg->server_privkey, sizeof(cfg->server_privkey), val);
            } else if (strcmp(key, "x509.crl") == 0) {
                copy_str_field(cfg->server_crl, sizeof(cfg->server_crl), val);
            }
        } else if (sec == SEC_ENGINE) {
            if (strcmp(key, "expect_no_pad") == 0) {
                cfg->expect_no_pad = parse_bool_val(val);
            } else if (strcmp(key, "require_alpn_sunrpc") == 0) {
                cfg->require_alpn_sunrpc = parse_bool_val(val);
            } else if (strcmp(key, "max_conns") == 0) {
                uint32_t v = (uint32_t)strtoul(val, nullptr, 10);
                if (v >= 4 && v <= 4096) {
                    cfg->max_conns = v;
                }
            } else if (strcmp(key, "timeout_ms") == 0) {
                uint32_t v = (uint32_t)strtoul(val, nullptr, 10);
                if (v >= 100 && v <= 300'000) {
                    cfg->default_timeout_ms = v;
                }
            } else if (strcmp(key, "min_wait_usec") == 0) {
                cfg->min_wait_usec = (uint32_t)strtoul(val, nullptr, 10);
            }
        }
    }

    (void)fclose(fp);
    return 0;
}

void kettles_config_to_tls_cfg(const struct KettlesConfig cfg[restrict static 1],
                               struct TlsBackendConfig out[restrict static 1])
{
    *out = (struct TlsBackendConfig){
        .client_truststore = cfg->client_truststore[0] != '\0' ? cfg->client_truststore : nullptr,
        .client_cert = cfg->client_cert[0] != '\0' ? cfg->client_cert : nullptr,
        .client_privkey = cfg->client_privkey[0] != '\0' ? cfg->client_privkey : nullptr,
        .client_crl = cfg->client_crl[0] != '\0' ? cfg->client_crl : nullptr,
        .server_truststore = cfg->server_truststore[0] != '\0' ? cfg->server_truststore : nullptr,
        .server_cert = cfg->server_cert[0] != '\0' ? cfg->server_cert : nullptr,
        .server_privkey = cfg->server_privkey[0] != '\0' ? cfg->server_privkey : nullptr,
        .server_crl = cfg->server_crl[0] != '\0' ? cfg->server_crl : nullptr,
        .require_alpn_sunrpc = cfg->require_alpn_sunrpc,
        .allow_psk_fallback = false,
    };
}

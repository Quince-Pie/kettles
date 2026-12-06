#include "profile.h"
#include "tls_backend.h"

#include <arpa/inet.h>
#include <errno.h>
#include <s2n.h>
#include <s2n/unstable/crl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

struct PemBlob {
    uint8_t *data;
    size_t len;
};

[[nodiscard]] static int read_file_bytes(const char *path, struct PemBlob out[restrict static 1])
{
    *out = (struct PemBlob){};
    if (path == nullptr || path[0] == '\0') {
        return -EINVAL;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == nullptr) {
        return -errno;
    }
    if (fseek(fp, 0, SEEK_END) != 0) {
        int err = -errno;
        (void)fclose(fp);
        return err;
    }
    long sz = ftell(fp);
    if (sz <= 0 || sz > 4L * 1024L * 1024L) {
        (void)fclose(fp);
        return sz == 0 ? -EINVAL : -EFBIG;
    }
    if (fseek(fp, 0, SEEK_SET) != 0) {
        int err = -errno;
        (void)fclose(fp);
        return err;
    }
    size_t len = (size_t)sz;
    uint8_t *buf = calloc(1, len + 1U);
    if (buf == nullptr) {
        (void)fclose(fp);
        return -ENOMEM;
    }
    size_t nread = fread(buf, 1, len, fp);
    int ferr = ferror(fp);
    (void)fclose(fp);
    if (ferr != 0 || nread != len) {
        memset_explicit(buf, 0, len + 1U);
        free_sized(buf, len + 1U);
        return -EIO;
    }
    out->data = buf;
    out->len = len;
    return 0;
}

static void free_pem_blob(struct PemBlob blob[restrict static 1])
{
    if (blob->data != nullptr) {
        memset_explicit(blob->data, 0, blob->len + 1U);
        free_sized(blob->data, blob->len + 1U);
    }
    *blob = (struct PemBlob){};
}

constexpr size_t S2N_POOL_CAP = 128;
constexpr size_t S2N_PSK_CACHE_CAP = 8;

struct S2nCrlBind {
    struct s2n_crl *crl;
    uint64_t issuer_hash;
};

struct S2nPskCacheEntry {
    struct s2n_psk *psk;
    uint8_t identity[KETTLES_MAX_PSK_ID];
    uint8_t secret[64];
    uint16_t identity_len;
    uint16_t secret_len;
    enum Tls13HashAlg hmac_alg;
    bool valid;
};

struct TlsBackendCtx {
    struct s2n_config *client_anon_cfg;
    struct s2n_config *client_mtls_cfg;
    struct s2n_config *server_cfg;
    struct s2n_config *client_psk_cfg;
    struct s2n_config *server_psk_cfg;

    struct s2n_cert_chain_and_key *client_default_cert;
    struct s2n_cert_chain_and_key *server_default_cert;
    struct S2nCrlBind client_crl_bind;
    struct S2nCrlBind server_crl_bind;

    /* Pre-allocated connection+wrapper pools recycled via s2n_connection_wipe() */
    struct TlsBackendConn *client_pool[S2N_POOL_CAP];
    struct TlsBackendConn *server_pool[S2N_POOL_CAP];
    size_t client_pool_len;
    size_t server_pool_len;

    /* Reusable s2n_psk cache avoiding per-handshake s2n_external_psk_new/free */
    struct S2nPskCacheEntry psk_cache[S2N_PSK_CACHE_CAP];
    size_t psk_cache_next;

    char *client_truststore;
    bool require_alpn_sunrpc;
};

struct TlsBackendConn {
    struct TlsBackendCtx *ctx;
    struct s2n_connection *conn;
    struct s2n_config *ephemeral_cfg;
    struct s2n_cert_chain_and_key *ephemeral_cert;

    struct TlsBuffer *cur_rx;
    struct TlsBuffer *cur_tx;
    struct Tls13AppSecrets secrets;

    enum TlsRole role;
    enum HandshakeAuthMode auth_mode;
    char expected_peername[256];
    uint32_t psk_serials[KETTLES_MAX_PSKS];
    uint8_t psk_ids[KETTLES_MAX_PSKS][KETTLES_MAX_PSK_ID];
    uint16_t psk_id_lens[KETTLES_MAX_PSKS];
    size_t num_psks;
    bool has_peername;
};

static bool s2n_initialized = false;

static int s2n_io_recv_cb(void *io_ctx, uint8_t *buf, uint32_t len)
{
    struct TlsBackendConn *c = io_ctx;
    if (c == nullptr || c->cur_rx == nullptr) {
        errno = EAGAIN;
        return -1;
    }
    size_t avail = c->cur_rx->len - c->cur_rx->pos;
    if (avail == 0) {
        errno = EAGAIN;
        return -1;
    }
    size_t take = avail < (size_t)len ? avail : (size_t)len;
    memcpy(buf, c->cur_rx->data + c->cur_rx->pos, take);
    c->cur_rx->pos += take;
    return (int)take;
}

static int s2n_io_send_cb(void *io_ctx, const uint8_t *buf, uint32_t len)
{
    struct TlsBackendConn *c = io_ctx;
    if (c == nullptr || c->cur_tx == nullptr) {
        errno = EAGAIN;
        return -1;
    }
    size_t space = c->cur_tx->cap - c->cur_tx->len;
    if (space == 0) {
        errno = EAGAIN;
        return -1;
    }
    size_t take = space < (size_t)len ? space : (size_t)len;
    memcpy(c->cur_tx->data + c->cur_tx->len, buf, take);
    c->cur_tx->len += take;
    return (int)take;
}

static int s2n_keylog_capture_cb(void *ctx, struct s2n_connection *conn, uint8_t *logline,
                                 size_t len)
{
    (void)ctx;
    struct TlsBackendConn *c = s2n_connection_get_ctx(conn);
    if (c != nullptr && logline != nullptr && len > 0) {
        kdf_parse_nss_keylog_line((const char *)logline, len, &c->secrets);
    }
    return S2N_SUCCESS;
}

/*
 * On server mTLS, s2n-tls already validated the client's X.509 chain against
 * the configured trust store; accept any subject/SAN from a CA-trusted client.
 */
static uint8_t s2n_server_accept_client_host(const char *host_name, size_t host_name_len,
                                             void *data)
{
    (void)host_name;
    (void)host_name_len;
    (void)data;
    return 1;
}

static uint8_t s2n_client_verify_host(const char *host_name, size_t host_name_len, void *data)
{
    const struct TlsBackendConn *c = data;
    if (c == nullptr || !c->has_peername) {
        return 1;
    }
    const char *peer = c->expected_peername;
    size_t peer_len = strlen(peer);
    if (host_name_len == peer_len && strncasecmp(host_name, peer, peer_len) == 0) {
        return 1;
    }
    /* RFC 6125 single-label wildcard (*.example.com) */
    if (host_name_len > 2U && host_name[0] == '*' && host_name[1] == '.') {
        const char *dot = strchr(peer, '.');
        if (dot != nullptr) {
            size_t suffix_len = strlen(dot);
            if (suffix_len == host_name_len - 1U &&
                strncasecmp(dot, host_name + 1, suffix_len) == 0) {
                return 1;
            }
        }
    }
    return 0;
}

static bool is_ip_literal(const char *s)
{
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    unsigned char c0 = (unsigned char)s[0];
    bool starts_digit = (c0 >= '0' && c0 <= '9');
    bool starts_hex_or_colon =
        starts_digit || c0 == ':' || (c0 >= 'a' && c0 <= 'f') || (c0 >= 'A' && c0 <= 'F');
    if (!starts_hex_or_colon) {
        return false;
    }
    if (starts_digit && strchr(s, '.') != nullptr) {
        struct in_addr a4 = {};
        if (inet_pton(AF_INET, s, &a4) == 1) {
            return true;
        }
    }
    if (strchr(s, ':') != nullptr) {
        struct in6_addr a6 = {};
        if (inet_pton(AF_INET6, s, &a6) == 1) {
            return true;
        }
    }
    return false;
}

static int s2n_crl_cb(struct s2n_crl_lookup *lookup, void *context)
{
    const struct S2nCrlBind *b = context;
    if (b == nullptr || b->crl == nullptr) {
        return s2n_crl_lookup_ignore(lookup);
    }
    uint64_t cert_issuer = 0;
    if (s2n_crl_lookup_get_cert_issuer_hash(lookup, &cert_issuer) == S2N_SUCCESS &&
        cert_issuer == b->issuer_hash) {
        return s2n_crl_lookup_set(lookup, b->crl);
    }
    return s2n_crl_lookup_ignore(lookup);
}

[[nodiscard]] static int configure_s2n_base(struct s2n_config *cfg, const char *truststore,
                                            struct S2nCrlBind *crl_bind, bool set_alpn)
{
    if (s2n_config_set_cipher_preferences(cfg, "default_tls13") != S2N_SUCCESS) {
        return -EINVAL;
    }
    /* CRITICAL for Linux 6.18 NFSv4: disable NewSessionTicket to keep rec_seq == 0
     * and avoid xprtsock.c's 2-byte/workqueue handshake record drain bug. */
    if (s2n_config_set_session_tickets_onoff(cfg, 0) != S2N_SUCCESS ||
        s2n_config_set_initial_ticket_count(cfg, 0) != S2N_SUCCESS) {
        return -EINVAL;
    }
    if (s2n_config_set_key_log_cb(cfg, s2n_keylog_capture_cb, nullptr) != S2N_SUCCESS) {
        return -EINVAL;
    }
    if (set_alpn) {
        static const char *const alpn_list[1] = {KETTLES_ALPN_SUNRPC};
        if (s2n_config_set_protocol_preferences(cfg, alpn_list, 1) != S2N_SUCCESS) {
            return -EINVAL;
        }
    }
    if (truststore != nullptr && truststore[0] != '\0') {
        if (s2n_config_set_verification_ca_location(cfg, truststore, nullptr) != S2N_SUCCESS) {
            return -ENOENT;
        }
    } else {
        if (s2n_config_load_system_certs(cfg) != S2N_SUCCESS) {
            return -ENOENT;
        }
    }
    if (crl_bind != nullptr && crl_bind->crl != nullptr) {
        if (s2n_config_set_crl_lookup_cb(cfg, s2n_crl_cb, crl_bind) != S2N_SUCCESS) {
            return -EINVAL;
        }
    }
    return 0;
}

[[nodiscard]] static int load_crl_file(const char *path, struct s2n_crl **out_crl,
                                       uint64_t out_hash[restrict static 1])
{
    *out_crl = nullptr;
    *out_hash = 0;
    if (path == nullptr || path[0] == '\0') {
        return 0;
    }
    struct PemBlob crl_pem = {};
    int rc = read_file_bytes(path, &crl_pem);
    if (rc != 0) {
        return rc;
    }
    struct s2n_crl *crl = s2n_crl_new();
    if (crl == nullptr || s2n_crl_load_pem(crl, crl_pem.data, crl_pem.len) != S2N_SUCCESS ||
        s2n_crl_get_issuer_hash(crl, out_hash) != S2N_SUCCESS) {
        if (crl != nullptr) {
            (void)s2n_crl_free(&crl);
        }
        free_pem_blob(&crl_pem);
        return -EINVAL;
    }
    free_pem_blob(&crl_pem);
    *out_crl = crl;
    return 0;
}

[[nodiscard]] static int load_cert_pair_files(const char *cert_path, const char *key_path,
                                              struct s2n_cert_chain_and_key **out_pair)
{
    *out_pair = nullptr;
    struct PemBlob cert_pem = {};
    struct PemBlob key_pem = {};
    int rc = read_file_bytes(cert_path, &cert_pem);
    if (rc != 0) {
        return rc;
    }
    rc = read_file_bytes(key_path, &key_pem);
    if (rc != 0) {
        free_pem_blob(&cert_pem);
        return rc;
    }

    struct s2n_cert_chain_and_key *pair = s2n_cert_chain_and_key_new();
    if (pair == nullptr) {
        free_pem_blob(&key_pem);
        free_pem_blob(&cert_pem);
        return -ENOMEM;
    }
    if (s2n_cert_chain_and_key_load_pem_bytes(pair, cert_pem.data, (uint32_t)cert_pem.len,
                                              key_pem.data, (uint32_t)key_pem.len) != S2N_SUCCESS) {
        (void)s2n_cert_chain_and_key_free(pair);
        free_pem_blob(&key_pem);
        free_pem_blob(&cert_pem);
        return -EINVAL;
    }
    free_pem_blob(&key_pem);
    free_pem_blob(&cert_pem);
    *out_pair = pair;
    return 0;
}

static void s2n_ctx_destroy(struct TlsBackendCtx *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    for (size_t i = 0; i < ctx->client_pool_len; ++i) {
        if (ctx->client_pool[i]->conn != nullptr) {
            (void)s2n_connection_free(ctx->client_pool[i]->conn);
        }
        free_sized(ctx->client_pool[i], sizeof(*ctx->client_pool[i]));
    }
    for (size_t i = 0; i < ctx->server_pool_len; ++i) {
        if (ctx->server_pool[i]->conn != nullptr) {
            (void)s2n_connection_free(ctx->server_pool[i]->conn);
        }
        free_sized(ctx->server_pool[i], sizeof(*ctx->server_pool[i]));
    }
    for (size_t i = 0; i < S2N_PSK_CACHE_CAP; ++i) {
        if (ctx->psk_cache[i].psk != nullptr) {
            (void)s2n_psk_free(&ctx->psk_cache[i].psk);
        }
        memset_explicit(ctx->psk_cache[i].secret, 0, sizeof(ctx->psk_cache[i].secret));
    }
    if (ctx->client_anon_cfg != nullptr) {
        (void)s2n_config_free(ctx->client_anon_cfg);
    }
    if (ctx->client_mtls_cfg != nullptr) {
        (void)s2n_config_free(ctx->client_mtls_cfg);
    }
    if (ctx->server_cfg != nullptr) {
        (void)s2n_config_free(ctx->server_cfg);
    }
    if (ctx->client_psk_cfg != nullptr) {
        (void)s2n_config_free(ctx->client_psk_cfg);
    }
    if (ctx->server_psk_cfg != nullptr) {
        (void)s2n_config_free(ctx->server_psk_cfg);
    }
    if (ctx->client_default_cert != nullptr) {
        (void)s2n_cert_chain_and_key_free(ctx->client_default_cert);
    }
    if (ctx->server_default_cert != nullptr) {
        (void)s2n_cert_chain_and_key_free(ctx->server_default_cert);
    }
    if (ctx->client_crl_bind.crl != nullptr) {
        (void)s2n_crl_free(&ctx->client_crl_bind.crl);
    }
    if (ctx->server_crl_bind.crl != nullptr) {
        (void)s2n_crl_free(&ctx->server_crl_bind.crl);
    }
    if (ctx->client_truststore != nullptr) {
        free(ctx->client_truststore);
    }
    free_sized(ctx, sizeof(*ctx));
}

static int s2n_ctx_create(const struct TlsBackendConfig cfg[restrict static 1],
                          struct TlsBackendCtx **out_ctx)
{
    *out_ctx = nullptr;
    if (!s2n_initialized) {
        if (s2n_init() != S2N_SUCCESS) {
            return -EIO;
        }
        s2n_initialized = true;
    }

    struct TlsBackendCtx *ctx = calloc(1, sizeof(*ctx));
    if (ctx == nullptr) {
        return -ENOMEM;
    }
    ctx->require_alpn_sunrpc = cfg->require_alpn_sunrpc;
    if (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0') {
        ctx->client_truststore = strdup(cfg->client_truststore);
        if (ctx->client_truststore == nullptr) {
            s2n_ctx_destroy(ctx);
            return -ENOMEM;
        }
    }

    int rc = load_crl_file(cfg->client_crl, &ctx->client_crl_bind.crl,
                           &ctx->client_crl_bind.issuer_hash);
    if (rc != 0) {
        s2n_ctx_destroy(ctx);
        return rc;
    }
    rc = load_crl_file(cfg->server_crl, &ctx->server_crl_bind.crl,
                       &ctx->server_crl_bind.issuer_hash);
    if (rc != 0) {
        s2n_ctx_destroy(ctx);
        return rc;
    }

    bool has_client_cfg =
        (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0') ||
        (cfg->client_cert != nullptr && cfg->client_cert[0] != '\0');
    bool has_server_cfg = (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
                           cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0');

    /* 1. Client X.509 server-auth config (xprtsec=tls) */
    if (has_client_cfg || !has_server_cfg) {
        ctx->client_anon_cfg = s2n_config_new_minimal();
        if (ctx->client_anon_cfg == nullptr) {
            s2n_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_s2n_base(ctx->client_anon_cfg, cfg->client_truststore, &ctx->client_crl_bind,
                                cfg->require_alpn_sunrpc);
        if (rc != 0) {
            s2n_ctx_destroy(ctx);
            return rc;
        }
    }

    /* 2. Client mTLS config (xprtsec=mtls) when default client cert+key provided */
    if (cfg->client_cert != nullptr && cfg->client_privkey != nullptr &&
        cfg->client_cert[0] != '\0' && cfg->client_privkey[0] != '\0') {
        rc = load_cert_pair_files(cfg->client_cert, cfg->client_privkey, &ctx->client_default_cert);
        if (rc != 0) {
            s2n_ctx_destroy(ctx);
            return rc;
        }
        ctx->client_mtls_cfg = s2n_config_new_minimal();
        if (ctx->client_mtls_cfg == nullptr) {
            s2n_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_s2n_base(ctx->client_mtls_cfg, cfg->client_truststore, &ctx->client_crl_bind,
                                cfg->require_alpn_sunrpc);
        if (rc != 0 ||
            s2n_config_add_cert_chain_and_key_to_store(ctx->client_mtls_cfg,
                                                       ctx->client_default_cert) != S2N_SUCCESS ||
            s2n_config_set_client_auth_type(ctx->client_mtls_cfg, S2N_CERT_AUTH_OPTIONAL) !=
                S2N_SUCCESS) {
            s2n_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
    }

    /* 3. Server config (supports BOTH xprtsec=tls and xprtsec=mtls via S2N_CERT_AUTH_OPTIONAL) */
    if (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
        cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0') {
        rc = load_cert_pair_files(cfg->server_cert, cfg->server_privkey, &ctx->server_default_cert);
        if (rc != 0) {
            s2n_ctx_destroy(ctx);
            return rc;
        }
        ctx->server_cfg = s2n_config_new_minimal();
        if (ctx->server_cfg == nullptr) {
            s2n_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_s2n_base(ctx->server_cfg, cfg->server_truststore, &ctx->server_crl_bind,
                                cfg->require_alpn_sunrpc);
        if (rc != 0 ||
            s2n_config_add_cert_chain_and_key_to_store(ctx->server_cfg, ctx->server_default_cert) !=
                S2N_SUCCESS ||
            s2n_config_set_client_auth_type(ctx->server_cfg, S2N_CERT_AUTH_OPTIONAL) !=
                S2N_SUCCESS ||
            s2n_config_set_verify_host_callback(ctx->server_cfg, s2n_server_accept_client_host,
                                                nullptr) != S2N_SUCCESS) {
            s2n_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
    }

    /* 4. External PSK client/server configs (TLS 1.3 RFC 8446 external PSK) */
    ctx->client_psk_cfg = s2n_config_new_minimal();
    ctx->server_psk_cfg = s2n_config_new_minimal();
    if (ctx->client_psk_cfg == nullptr || ctx->server_psk_cfg == nullptr) {
        s2n_ctx_destroy(ctx);
        return -ENOMEM;
    }
    if (s2n_config_set_cipher_preferences(ctx->client_psk_cfg, "default_tls13") != S2N_SUCCESS ||
        s2n_config_set_cipher_preferences(ctx->server_psk_cfg, "default_tls13") != S2N_SUCCESS ||
        s2n_config_set_session_tickets_onoff(ctx->client_psk_cfg, 0) != S2N_SUCCESS ||
        s2n_config_set_session_tickets_onoff(ctx->server_psk_cfg, 0) != S2N_SUCCESS ||
        s2n_config_set_initial_ticket_count(ctx->server_psk_cfg, 0) != S2N_SUCCESS ||
        s2n_config_set_key_log_cb(ctx->client_psk_cfg, s2n_keylog_capture_cb, nullptr) !=
            S2N_SUCCESS ||
        s2n_config_set_key_log_cb(ctx->server_psk_cfg, s2n_keylog_capture_cb, nullptr) !=
            S2N_SUCCESS ||
        s2n_config_set_psk_mode(ctx->client_psk_cfg, S2N_PSK_MODE_EXTERNAL) != S2N_SUCCESS ||
        s2n_config_set_psk_mode(ctx->server_psk_cfg, S2N_PSK_MODE_EXTERNAL) != S2N_SUCCESS) {
        s2n_ctx_destroy(ctx);
        return -EINVAL;
    }
    if (cfg->require_alpn_sunrpc) {
        static const char *const alpn_list[1] = {KETTLES_ALPN_SUNRPC};
        (void)s2n_config_set_protocol_preferences(ctx->client_psk_cfg, alpn_list, 1);
        (void)s2n_config_set_protocol_preferences(ctx->server_psk_cfg, alpn_list, 1);
    }

    *out_ctx = ctx;
    return 0;
}

[[nodiscard]] static struct s2n_psk *s2n_get_or_cache_psk(struct TlsBackendCtx *ctx,
                                                          const struct TlsPskEntry *e)
{
    if (e->secret_len <= sizeof(ctx->psk_cache[0].secret) &&
        e->identity_len <= sizeof(ctx->psk_cache[0].identity)) {
        for (size_t i = 0; i < S2N_PSK_CACHE_CAP; ++i) {
            struct S2nPskCacheEntry *ce = &ctx->psk_cache[i];
            if (ce->valid && ce->hmac_alg == e->hmac_alg && ce->identity_len == e->identity_len &&
                ce->secret_len == e->secret_len &&
                memcmp(ce->identity, e->identity, e->identity_len) == 0 &&
                memcmp(ce->secret, e->secret, e->secret_len) == 0) {
                return ce->psk;
            }
        }
    }

    struct s2n_psk *psk = s2n_external_psk_new();
    if (psk == nullptr) {
        return nullptr;
    }
    s2n_psk_hmac hmac =
        (e->hmac_alg == TLS13_HASH_SHA384) ? S2N_PSK_HMAC_SHA384 : S2N_PSK_HMAC_SHA256;
    if (s2n_psk_set_identity(psk, e->identity, e->identity_len) != S2N_SUCCESS ||
        s2n_psk_set_secret(psk, e->secret, e->secret_len) != S2N_SUCCESS ||
        s2n_psk_set_hmac(psk, hmac) != S2N_SUCCESS) {
        (void)s2n_psk_free(&psk);
        return nullptr;
    }

    if (e->secret_len <= sizeof(ctx->psk_cache[0].secret) &&
        e->identity_len <= sizeof(ctx->psk_cache[0].identity)) {
        size_t slot = ctx->psk_cache_next % S2N_PSK_CACHE_CAP;
        ctx->psk_cache_next++;
        struct S2nPskCacheEntry *ce = &ctx->psk_cache[slot];
        if (ce->psk != nullptr) {
            (void)s2n_psk_free(&ce->psk);
            memset_explicit(ce->secret, 0, sizeof(ce->secret));
        }
        ce->psk = psk;
        memcpy(ce->identity, e->identity, e->identity_len);
        memcpy(ce->secret, e->secret, e->secret_len);
        ce->identity_len = e->identity_len;
        ce->secret_len = (uint16_t)e->secret_len;
        ce->hmac_alg = e->hmac_alg;
        ce->valid = true;
        return ce->psk;
    }
    return psk;
}

static void s2n_conn_destroy(struct TlsBackendConn *c)
{
    TracyCZoneN(zone, "s2n_conn_destroy", true);
    if (c == nullptr) {
        TracyCZoneEnd(zone);
        return;
    }
    kdf_wipe_secrets(&c->secrets);
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;
    c->has_peername = false;
    c->num_psks = 0;

    bool had_ephemeral = (c->ephemeral_cfg != nullptr || c->ephemeral_cert != nullptr);
    bool pooled = false;
    if (c->conn != nullptr) {
        if (!had_ephemeral && c->ctx != nullptr && s2n_connection_wipe(c->conn) == S2N_SUCCESS) {
            if (c->role == TLS_ROLE_SERVER && c->ctx->server_pool_len < S2N_POOL_CAP) {
                c->ctx->server_pool[c->ctx->server_pool_len++] = c;
                pooled = true;
            } else if (c->role == TLS_ROLE_CLIENT && c->ctx->client_pool_len < S2N_POOL_CAP) {
                c->ctx->client_pool[c->ctx->client_pool_len++] = c;
                pooled = true;
            }
        }
        if (!pooled) {
            (void)s2n_connection_free(c->conn);
            c->conn = nullptr;
        }
    }
    if (c->ephemeral_cfg != nullptr) {
        (void)s2n_config_free(c->ephemeral_cfg);
        c->ephemeral_cfg = nullptr;
    }
    if (c->ephemeral_cert != nullptr) {
        (void)s2n_cert_chain_and_key_free(c->ephemeral_cert);
        c->ephemeral_cert = nullptr;
    }
    if (!pooled) {
        free_sized(c, sizeof(*c));
    }
    TracyCZoneEnd(zone);
}

static int s2n_conn_create(struct TlsBackendCtx *ctx,
                           const struct TlsHandshakeParams params[restrict static 1],
                           struct TlsBackendConn **out_conn)
{
    TracyCZoneN(zone, "s2n_conn_create", true);
    *out_conn = nullptr;
    int err = -EINVAL;
    struct TlsBackendConn *c = nullptr;
    struct s2n_config *use_cfg = nullptr;

    if (params->role == TLS_ROLE_SERVER && ctx->server_pool_len > 0) {
        c = ctx->server_pool[--ctx->server_pool_len];
    } else if (params->role == TLS_ROLE_CLIENT && ctx->client_pool_len > 0) {
        c = ctx->client_pool[--ctx->client_pool_len];
    } else {
        c = calloc(1, sizeof(*c));
        if (c == nullptr) {
            err = -ENOMEM;
            goto fail;
        }
        s2n_mode mode = (params->role == TLS_ROLE_SERVER) ? S2N_SERVER : S2N_CLIENT;
        c->conn = s2n_connection_new(mode);
        if (c->conn == nullptr) {
            err = -ENOMEM;
            goto fail;
        }
    }

    c->ctx = ctx;
    c->role = params->role;
    c->auth_mode = params->auth_mode;
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;
    c->secrets.has_client_secret = false;
    c->secrets.has_server_secret = false;
    c->has_peername = false;
    c->num_psks = 0;

    if (params->auth_mode == HS_AUTH_PSK) {
        if (params->num_psks == 0 || params->psks == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        use_cfg = (params->role == TLS_ROLE_SERVER) ? ctx->server_psk_cfg : ctx->client_psk_cfg;
    } else if (params->role == TLS_ROLE_SERVER) {
        if (ctx->server_cfg == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        use_cfg = ctx->server_cfg;
    } else {
        /* Client X.509 or UNAUTH */
        if (params->auth_mode == HS_AUTH_X509 && params->override_cert_pem != nullptr &&
            params->override_privkey_pem != nullptr) {
            c->ephemeral_cert = s2n_cert_chain_and_key_new();
            c->ephemeral_cfg = s2n_config_new_minimal();
            if (c->ephemeral_cert == nullptr || c->ephemeral_cfg == nullptr) {
                err = -ENOMEM;
                goto fail;
            }
            /* s2n_cert_chain_and_key_load_pem_bytes takes non-const uint8_t* but only reads. */
            uint8_t *cert_copy = malloc(params->override_cert_pem_len + 1U);
            uint8_t *key_copy = malloc(params->override_privkey_pem_len + 1U);
            if (cert_copy == nullptr || key_copy == nullptr) {
                if (cert_copy != nullptr) {
                    free_sized(cert_copy, params->override_cert_pem_len + 1U);
                }
                if (key_copy != nullptr) {
                    free_sized(key_copy, params->override_privkey_pem_len + 1U);
                }
                err = -ENOMEM;
                goto fail;
            }
            memcpy(cert_copy, params->override_cert_pem, params->override_cert_pem_len);
            cert_copy[params->override_cert_pem_len] = '\0';
            memcpy(key_copy, params->override_privkey_pem, params->override_privkey_pem_len);
            key_copy[params->override_privkey_pem_len] = '\0';

            int lrc = s2n_cert_chain_and_key_load_pem_bytes(
                c->ephemeral_cert, cert_copy, (uint32_t)params->override_cert_pem_len, key_copy,
                (uint32_t)params->override_privkey_pem_len);
            memset_explicit(key_copy, 0, params->override_privkey_pem_len + 1U);
            free_sized(key_copy, params->override_privkey_pem_len + 1U);
            free_sized(cert_copy, params->override_cert_pem_len + 1U);

            if (lrc != S2N_SUCCESS ||
                configure_s2n_base(c->ephemeral_cfg, ctx->client_truststore, nullptr,
                                   ctx->require_alpn_sunrpc) != 0 ||
                s2n_config_add_cert_chain_and_key_to_store(c->ephemeral_cfg, c->ephemeral_cert) !=
                    S2N_SUCCESS ||
                s2n_config_set_client_auth_type(c->ephemeral_cfg, S2N_CERT_AUTH_OPTIONAL) !=
                    S2N_SUCCESS) {
                err = -ENOKEY;
                goto fail;
            }
            use_cfg = c->ephemeral_cfg;
        } else if (params->auth_mode == HS_AUTH_X509) {
            if (ctx->client_mtls_cfg == nullptr) {
                err = -ENOKEY;
                goto fail;
            }
            use_cfg = ctx->client_mtls_cfg;
        } else {
            if (ctx->client_anon_cfg == nullptr) {
                err = -ENOKEY;
                goto fail;
            }
            use_cfg = ctx->client_anon_cfg;
        }
    }

    if (s2n_connection_set_config(c->conn, use_cfg) != S2N_SUCCESS) {
        err = -EINVAL;
        goto fail;
    }

    /* CRITICAL: never call nanosleep() inside event loop on TLS errors! */
    if (s2n_connection_set_blinding(c->conn, S2N_SELF_SERVICE_BLINDING) != S2N_SUCCESS) {
        err = -EINVAL;
        goto fail;
    }

    /* Keep recv buffering disabled so s2n-tls never over-reads past Finished into app data. */
    (void)s2n_connection_set_recv_buffering(c->conn, false);

    if (s2n_connection_set_ctx(c->conn, c) != S2N_SUCCESS ||
        s2n_connection_set_recv_cb(c->conn, s2n_io_recv_cb) != S2N_SUCCESS ||
        s2n_connection_set_send_cb(c->conn, s2n_io_send_cb) != S2N_SUCCESS ||
        s2n_connection_set_recv_ctx(c->conn, c) != S2N_SUCCESS ||
        s2n_connection_set_send_ctx(c->conn, c) != S2N_SUCCESS) {
        err = -EINVAL;
        goto fail;
    }

    if (params->role == TLS_ROLE_CLIENT && params->peername != nullptr &&
        params->peername[0] != '\0') {
        size_t plen = strlen(params->peername);
        if (plen >= sizeof(c->expected_peername)) {
            plen = sizeof(c->expected_peername) - 1U;
        }
        memcpy(c->expected_peername, params->peername, plen);
        c->expected_peername[plen] = '\0';
        c->has_peername = true;

        /* RFC 6066 prohibits literal IPs in SNI extension; still verify against cert CN/SAN. */
        if (!is_ip_literal(c->expected_peername)) {
            (void)s2n_set_server_name(c->conn, c->expected_peername);
        }
        (void)s2n_connection_set_verify_host_callback(c->conn, s2n_client_verify_host, c);
    }

    if (params->auth_mode == HS_AUTH_PSK) {
        size_t count = params->num_psks < KETTLES_MAX_PSKS ? params->num_psks : KETTLES_MAX_PSKS;
        for (size_t i = 0; i < count; ++i) {
            const struct TlsPskEntry *e = &params->psks[i];
            bool cacheable = e->secret_len <= sizeof(ctx->psk_cache[0].secret) &&
                             e->identity_len <= sizeof(ctx->psk_cache[0].identity);
            struct s2n_psk *psk = s2n_get_or_cache_psk(ctx, e);
            if (psk == nullptr) {
                err = -ENOMEM;
                goto fail;
            }
            int arc = s2n_connection_append_psk(c->conn, psk);
            if (!cacheable) {
                (void)s2n_psk_free(&psk);
            }
            if (arc != S2N_SUCCESS) {
                err = -EINVAL;
                goto fail;
            }

            c->psk_serials[i] = e->key_serial;
            c->psk_id_lens[i] = e->identity_len;
            memcpy(c->psk_ids[i], e->identity, e->identity_len);
            c->num_psks++;
        }
    }

    *out_conn = c;
    TracyCZoneEnd(zone);
    return 0;

fail:
    if (c != nullptr) {
        s2n_conn_destroy(c);
    }
    TracyCZoneEnd(zone);
    return err;
}

static enum TlsStepStatus s2n_conn_step(struct TlsBackendConn *c,
                                        struct TlsBuffer rx[restrict static 1],
                                        struct TlsBuffer tx[restrict static 1],
                                        struct TlsHandshakeResult res[restrict static 1])
{
    TracyCZoneN(zone, "s2n_conn_step", true);
    *res = (struct TlsHandshakeResult){};

    c->cur_rx = rx;
    c->cur_tx = tx;
    s2n_blocked_status blocked = S2N_NOT_BLOCKED;
    int rc = s2n_negotiate(c->conn, &blocked);
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;

    if (rc != S2N_SUCCESS) {
        int etype = s2n_error_get_type(s2n_errno);
        if (etype == S2N_ERR_T_BLOCKED) {
            TracyCZoneEnd(zone);
            return (blocked == S2N_BLOCKED_ON_WRITE) ? TLS_STEP_WANT_WRITE : TLS_STEP_WANT_READ;
        }
        res->error_detail = s2n_strerror(s2n_errno, "EN");
        res->positive_errno = (etype == S2N_ERR_T_IO) ? EIO : EACCES;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    /* Enforce RFC 9289 TLS 1.3 strictly */
    if (s2n_connection_get_actual_protocol_version(c->conn) != S2N_TLS13) {
        res->error_detail = "TLS 1.3 required";
        res->positive_errno = EACCES;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (c->ctx->require_alpn_sunrpc) {
        const char *alpn = s2n_get_application_protocol(c->conn);
        if (alpn == nullptr || strcmp(alpn, KETTLES_ALPN_SUNRPC) != 0) {
            res->error_detail = "ALPN sunrpc required";
            res->positive_errno = EACCES;
            TracyCZoneEnd(zone);
            return TLS_STEP_ERROR;
        }
    }

    uint8_t iana0 = 0;
    uint8_t iana1 = 0;
    if (s2n_connection_get_cipher_iana_value(c->conn, &iana0, &iana1) != S2N_SUCCESS) {
        res->error_detail = "no negotiated cipher";
        res->positive_errno = EIO;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }
    enum Tls13CipherSuite suite = (enum Tls13CipherSuite)(((uint16_t)iana0 << 8) | (uint16_t)iana1);
    res->cipher_suite = suite;
    const char *kex_name = nullptr;
    if (s2n_connection_get_key_exchange_group(c->conn, &kex_name) == S2N_SUCCESS) {
        res->kex_group = kex_name;
    }

    if (!c->secrets.has_client_secret || !c->secrets.has_server_secret) {
        res->positive_errno = EIO;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    const uint8_t *tx_secret = (c->role == TLS_ROLE_CLIENT) ? c->secrets.client_traffic_secret
                                                            : c->secrets.server_traffic_secret;
    size_t tx_secret_len =
        (c->role == TLS_ROLE_CLIENT) ? c->secrets.client_secret_len : c->secrets.server_secret_len;
    const uint8_t *rx_secret = (c->role == TLS_ROLE_CLIENT) ? c->secrets.server_traffic_secret
                                                            : c->secrets.client_traffic_secret;
    size_t rx_secret_len =
        (c->role == TLS_ROLE_CLIENT) ? c->secrets.server_secret_len : c->secrets.client_secret_len;

    if (kdf_derive_ktls_blob(suite, tx_secret, tx_secret_len, 0, &res->tx_blob) != 0 ||
        kdf_derive_ktls_blob(suite, rx_secret, rx_secret_len, 0, &res->rx_blob) != 0) {
        kdf_wipe_blob(&res->tx_blob);
        kdf_wipe_blob(&res->rx_blob);
        res->positive_errno = EIO;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    /* Check peer authentication (mTLS client cert or PSK identity) */
    if (c->auth_mode == HS_AUTH_PSK) {
        uint16_t id_len = 0;
        if (s2n_connection_get_negotiated_psk_identity_length(c->conn, &id_len) == S2N_SUCCESS &&
            id_len > 0 && id_len <= KETTLES_MAX_PSK_ID) {
            uint8_t id_buf[KETTLES_MAX_PSK_ID] = {};
            if (s2n_connection_get_negotiated_psk_identity(c->conn, id_buf, id_len) ==
                S2N_SUCCESS) {
                for (size_t i = 0; i < c->num_psks; ++i) {
                    if (c->psk_id_lens[i] == id_len && memcmp(c->psk_ids[i], id_buf, id_len) == 0) {
                        res->peer_authenticated = true;
                        res->matched_psk_serial = c->psk_serials[i];
                        break;
                    }
                }
            }
        }
    } else if (c->role == TLS_ROLE_SERVER) {
        uint8_t *chain_der = nullptr;
        uint32_t chain_len = 0;
        if (s2n_connection_get_client_cert_chain(c->conn, &chain_der, &chain_len) == S2N_SUCCESS &&
            chain_der != nullptr && chain_len > 3U) {
            /* RFC 5246 format: 3-byte big-endian leaf length + leaf DER */
            uint32_t leaf_len = ((uint32_t)chain_der[0] << 16) | ((uint32_t)chain_der[1] << 8) |
                                (uint32_t)chain_der[2];
            if (leaf_len > 0 && 3U + leaf_len <= chain_len) {
                kdf_sha256(chain_der + 3, leaf_len, res->peer_cert_sha256);
                res->has_peer_cert_hash = true;
            }
            res->peer_authenticated = true;
        }
    } else {
        /* Client always authenticates the server via X.509 */
        res->peer_authenticated = true;
    }

    kdf_wipe_secrets(&c->secrets);
    TracyCZoneEnd(zone);
    return TLS_STEP_COMPLETE;
}

static const struct TlsBackendOps s2n_ops = {
    .name = "s2n-tls",
    .supports_external_psk = true,
    .ctx_create = s2n_ctx_create,
    .ctx_destroy = s2n_ctx_destroy,
    .conn_create = s2n_conn_create,
    .conn_destroy = s2n_conn_destroy,
    .conn_step = s2n_conn_step,
};

const struct TlsBackendOps *kettles_tls_backend_ops(void)
{
    return &s2n_ops;
}

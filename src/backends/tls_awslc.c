#include "profile.h"
#include "tls_backend.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <string.h>

/*
 * AWS-LC 5.14 backend (BoringSSL-derived with AWS AVX-512/VAES/SHA-NI assembly).
 *
 * Contract note: Upstream BoringSSL/AWS-LC intentionally omits raw RFC 8446
 * TLS 1.3 external PSK APIs (`supports_external_psk = false`). Full RFC 9289
 * X.509 server-auth (`xprtsec=tls`) and mutual TLS (`xprtsec=mtls`) are
 * supported and benchmarked here against s2n-tls, OpenSSL, GnuTLS, and mbedTLS.
 */

constexpr size_t AWSLC_POOL_CAP = 128;

struct TlsBackendCtx {
    SSL_CTX *client_anon_ctx;
    SSL_CTX *client_mtls_ctx;
    SSL_CTX *server_ctx;
    BIO_METHOD *bio_meth;
    struct TlsBackendConn *wrapper_pool[AWSLC_POOL_CAP];
    size_t wrapper_pool_len;
    bool require_alpn_sunrpc;
};

struct TlsBackendConn {
    struct TlsBackendCtx *ctx;
    SSL *ssl;
    struct TlsBuffer *cur_rx;
    struct TlsBuffer *cur_tx;
    struct Tls13AppSecrets secrets;
    enum TlsRole role;
};

static int awslc_bio_read(BIO *b, char *data, int dlen)
{
    struct TlsBackendConn *c = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (c == nullptr || c->cur_rx == nullptr || dlen <= 0) {
        BIO_set_retry_read(b);
        return -1;
    }
    size_t avail = c->cur_rx->len - c->cur_rx->pos;
    if (avail == 0) {
        BIO_set_retry_read(b);
        return -1;
    }
    size_t take = avail < (size_t)dlen ? avail : (size_t)dlen;
    memcpy(data, c->cur_rx->data + c->cur_rx->pos, take);
    c->cur_rx->pos += take;
    return (int)take;
}

static int awslc_bio_write(BIO *b, const char *data, int dlen)
{
    struct TlsBackendConn *c = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (c == nullptr || c->cur_tx == nullptr || dlen <= 0) {
        BIO_set_retry_write(b);
        return -1;
    }
    size_t space = c->cur_tx->cap - c->cur_tx->len;
    if (space == 0) {
        BIO_set_retry_write(b);
        return -1;
    }
    size_t take = space < (size_t)dlen ? space : (size_t)dlen;
    memcpy(c->cur_tx->data + c->cur_tx->len, data, take);
    c->cur_tx->len += take;
    return (int)take;
}

static long awslc_bio_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    (void)b;
    (void)num;
    (void)ptr;
    return cmd == BIO_CTRL_FLUSH ? 1 : 0;
}

static void awslc_keylog_cb(const SSL *ssl, const char *line)
{
    struct TlsBackendConn *c = SSL_get_app_data(ssl);
    if (c != nullptr && line != nullptr) {
        kdf_parse_nss_keylog_line(line, strlen(line), &c->secrets);
    }
}

static int awslc_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                                const unsigned char *in, unsigned int inlen, void *arg)
{
    (void)ssl;
    const struct TlsBackendCtx *ctx = arg;
    static constexpr unsigned char sunrpc_proto[7] = {6, 's', 'u', 'n', 'r', 'p', 'c'};
    unsigned char *sel = nullptr;
    unsigned char sel_len = 0;
    if (SSL_select_next_proto(&sel, &sel_len, sunrpc_proto, sizeof(sunrpc_proto), in, inlen) ==
        OPENSSL_NPN_NEGOTIATED) {
        *out = sel;
        *outlen = sel_len;
        return SSL_TLSEXT_ERR_OK;
    }
    return ctx->require_alpn_sunrpc ? SSL_TLSEXT_ERR_ALERT_FATAL : SSL_TLSEXT_ERR_NOACK;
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

[[nodiscard]] static int configure_awslc_ctx(SSL_CTX *sctx, const struct TlsBackendCtx *ctx,
                                             bool is_server, const char *truststore,
                                             const char *crl_path)
{
    if (SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION) != 1) {
        return -EINVAL;
    }
    (void)SSL_CTX_set_num_tickets(sctx, 0);
    (void)SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);
    SSL_CTX_set_keylog_callback(sctx, awslc_keylog_cb);

    if (ctx->require_alpn_sunrpc) {
        if (is_server) {
            SSL_CTX_set_alpn_select_cb(sctx, awslc_alpn_select_cb, (void *)(uintptr_t)ctx);
        } else {
            static constexpr unsigned char sunrpc_proto[7] = {6, 's', 'u', 'n', 'r', 'p', 'c'};
            if (SSL_CTX_set_alpn_protos(sctx, sunrpc_proto, sizeof(sunrpc_proto)) != 0) {
                return -EINVAL;
            }
        }
    }

    if (truststore != nullptr && truststore[0] != '\0') {
        if (SSL_CTX_load_verify_locations(sctx, truststore, nullptr) != 1) {
            return -ENOENT;
        }
    } else {
        (void)SSL_CTX_set_default_verify_paths(sctx);
    }

    if (crl_path != nullptr && crl_path[0] != '\0') {
        X509_STORE *store = SSL_CTX_get_cert_store(sctx);
        X509_LOOKUP *lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
        if (lookup == nullptr || X509_load_crl_file(lookup, crl_path, X509_FILETYPE_PEM) <= 0) {
            return -ENOENT;
        }
        (void)X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK);
    }

    return 0;
}

static void awslc_ctx_destroy(struct TlsBackendCtx *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    for (size_t i = 0; i < ctx->wrapper_pool_len; ++i) {
        free_sized(ctx->wrapper_pool[i], sizeof(*ctx->wrapper_pool[i]));
    }
    SSL_CTX_free(ctx->client_anon_ctx);
    SSL_CTX_free(ctx->client_mtls_ctx);
    SSL_CTX_free(ctx->server_ctx);
    if (ctx->bio_meth != nullptr) {
        BIO_meth_free(ctx->bio_meth);
    }
    free_sized(ctx, sizeof(*ctx));
}

static int awslc_ctx_create(const struct TlsBackendConfig cfg[restrict static 1],
                            struct TlsBackendCtx **out_ctx)
{
    *out_ctx = nullptr;
    struct TlsBackendCtx *ctx = calloc(1, sizeof(*ctx));
    if (ctx == nullptr) {
        return -ENOMEM;
    }
    ctx->require_alpn_sunrpc = cfg->require_alpn_sunrpc;

    ctx->bio_meth = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "kettles_awslc_bio");
    if (ctx->bio_meth == nullptr || BIO_meth_set_read(ctx->bio_meth, awslc_bio_read) != 1 ||
        BIO_meth_set_write(ctx->bio_meth, awslc_bio_write) != 1 ||
        BIO_meth_set_ctrl(ctx->bio_meth, awslc_bio_ctrl) != 1) {
        awslc_ctx_destroy(ctx);
        return -ENOMEM;
    }

    bool has_client_cfg =
        (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0') ||
        (cfg->client_cert != nullptr && cfg->client_cert[0] != '\0');
    bool has_server_cfg = (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
                           cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0');
    int rc = 0;

    if (has_client_cfg || !has_server_cfg) {
        ctx->client_anon_ctx = SSL_CTX_new(TLS_client_method());
        if (ctx->client_anon_ctx == nullptr) {
            awslc_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_awslc_ctx(ctx->client_anon_ctx, ctx, false, cfg->client_truststore,
                                 cfg->client_crl);
        if (rc != 0) {
            awslc_ctx_destroy(ctx);
            return rc;
        }
        SSL_CTX_set_verify(ctx->client_anon_ctx, SSL_VERIFY_PEER, nullptr);
    }

    if (cfg->client_cert != nullptr && cfg->client_privkey != nullptr &&
        cfg->client_cert[0] != '\0' && cfg->client_privkey[0] != '\0') {
        ctx->client_mtls_ctx = SSL_CTX_new(TLS_client_method());
        if (ctx->client_mtls_ctx == nullptr) {
            awslc_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_awslc_ctx(ctx->client_mtls_ctx, ctx, false, cfg->client_truststore,
                                 cfg->client_crl);
        if (rc != 0 ||
            SSL_CTX_use_certificate_chain_file(ctx->client_mtls_ctx, cfg->client_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx->client_mtls_ctx, cfg->client_privkey,
                                        SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx->client_mtls_ctx) != 1) {
            awslc_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
        SSL_CTX_set_verify(ctx->client_mtls_ctx, SSL_VERIFY_PEER, nullptr);
    }

    if (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
        cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0') {
        ctx->server_ctx = SSL_CTX_new(TLS_server_method());
        if (ctx->server_ctx == nullptr) {
            awslc_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_awslc_ctx(ctx->server_ctx, ctx, true, cfg->server_truststore,
                                 cfg->server_crl);
        if (rc != 0 || SSL_CTX_use_certificate_chain_file(ctx->server_ctx, cfg->server_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx->server_ctx, cfg->server_privkey, SSL_FILETYPE_PEM) !=
                1 ||
            SSL_CTX_check_private_key(ctx->server_ctx) != 1) {
            awslc_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
        SSL_CTX_set_verify(ctx->server_ctx, SSL_VERIFY_PEER, nullptr);
    }

    *out_ctx = ctx;
    return 0;
}

static void awslc_conn_destroy(struct TlsBackendConn *c)
{
    TracyCZoneN(zone, "awslc_conn_destroy", true);
    if (c == nullptr) {
        TracyCZoneEnd(zone);
        return;
    }
    kdf_wipe_secrets(&c->secrets);
    if (c->ssl != nullptr) {
        SSL_free(c->ssl);
        c->ssl = nullptr;
    }
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;
    if (c->ctx != nullptr && c->ctx->wrapper_pool_len < AWSLC_POOL_CAP) {
        c->ctx->wrapper_pool[c->ctx->wrapper_pool_len++] = c;
        TracyCZoneEnd(zone);
        return;
    }
    free_sized(c, sizeof(*c));
    TracyCZoneEnd(zone);
}

static int awslc_conn_create(struct TlsBackendCtx *ctx,
                             const struct TlsHandshakeParams params[restrict static 1],
                             struct TlsBackendConn **out_conn)
{
    TracyCZoneN(zone, "awslc_conn_create", true);
    *out_conn = nullptr;
    int err = -EINVAL;
    struct TlsBackendConn *c = nullptr;
    SSL_CTX *use_ctx = nullptr;
    BIO *bio = nullptr;

    if (params->auth_mode == HS_AUTH_PSK) {
        err = -EOPNOTSUPP;
        goto fail;
    }

    if (params->role == TLS_ROLE_SERVER) {
        if (ctx->server_ctx == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        use_ctx = ctx->server_ctx;
    } else if (params->auth_mode == HS_AUTH_X509 && params->override_cert_pem == nullptr) {
        if (ctx->client_mtls_ctx == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        use_ctx = ctx->client_mtls_ctx;
    } else {
        if (ctx->client_anon_ctx == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        use_ctx = ctx->client_anon_ctx;
    }

    if (ctx->wrapper_pool_len > 0) {
        c = ctx->wrapper_pool[--ctx->wrapper_pool_len];
    } else {
        c = calloc(1, sizeof(*c));
        if (c == nullptr) {
            err = -ENOMEM;
            goto fail;
        }
    }
    c->ctx = ctx;
    c->role = params->role;
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;
    c->secrets.has_client_secret = false;
    c->secrets.has_server_secret = false;
    c->ssl = SSL_new(use_ctx);
    if (c->ssl == nullptr) {
        err = -ENOMEM;
        goto fail;
    }

    if (params->role == TLS_ROLE_CLIENT && params->auth_mode == HS_AUTH_X509 &&
        params->override_cert_pem != nullptr && params->override_privkey_pem != nullptr) {
        BIO *cbio = BIO_new_mem_buf(params->override_cert_pem, (int)params->override_cert_pem_len);
        BIO *kbio =
            BIO_new_mem_buf(params->override_privkey_pem, (int)params->override_privkey_pem_len);
        X509 *cert = cbio != nullptr ? PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr) : nullptr;
        EVP_PKEY *pkey =
            kbio != nullptr ? PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr) : nullptr;
        bool ok = cert != nullptr && pkey != nullptr && SSL_use_certificate(c->ssl, cert) == 1 &&
                  SSL_use_PrivateKey(c->ssl, pkey) == 1 && SSL_check_private_key(c->ssl) == 1;
        X509_free(cert);
        EVP_PKEY_free(pkey);
        BIO_free(cbio);
        BIO_free(kbio);
        if (!ok) {
            err = -ENOKEY;
            goto fail;
        }
    }

    bio = BIO_new(ctx->bio_meth);
    if (bio == nullptr) {
        err = -ENOMEM;
        goto fail;
    }
    BIO_set_data(bio, c);
    BIO_set_init(bio, 1);
    SSL_set_bio(c->ssl, bio, bio);
    SSL_set_app_data(c->ssl, c);

    if (params->role == TLS_ROLE_SERVER) {
        SSL_set_accept_state(c->ssl);
    } else {
        SSL_set_connect_state(c->ssl);
        if (params->peername != nullptr && params->peername[0] != '\0') {
            if (is_ip_literal(params->peername)) {
                (void)X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl), params->peername);
            } else {
                (void)SSL_set_tlsext_host_name(c->ssl, params->peername);
                (void)SSL_set1_host(c->ssl, params->peername);
            }
        }
    }

    *out_conn = c;
    TracyCZoneEnd(zone);
    return 0;

fail:
    if (c != nullptr) {
        awslc_conn_destroy(c);
    }
    TracyCZoneEnd(zone);
    return err;
}

static enum TlsStepStatus awslc_conn_step(struct TlsBackendConn *c,
                                          struct TlsBuffer rx[restrict static 1],
                                          struct TlsBuffer tx[restrict static 1],
                                          struct TlsHandshakeResult res[restrict static 1])
{
    TracyCZoneN(zone, "awslc_conn_step", true);
    *res = (struct TlsHandshakeResult){};

    c->cur_rx = rx;
    c->cur_tx = tx;
    int rc = SSL_do_handshake(c->ssl);
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;

    if (rc != 1) {
        int err = SSL_get_error(c->ssl, rc);
        if (err == SSL_ERROR_WANT_READ) {
            TracyCZoneEnd(zone);
            return TLS_STEP_WANT_READ;
        }
        if (err == SSL_ERROR_WANT_WRITE) {
            TracyCZoneEnd(zone);
            return TLS_STEP_WANT_WRITE;
        }
        long vrc = SSL_get_verify_result(c->ssl);
        if (vrc != X509_V_OK) {
            res->error_detail = X509_verify_cert_error_string(vrc);
        } else {
            uint32_t e = ERR_peek_last_error();
            if (e != 0U) {
                res->error_detail = ERR_reason_error_string(e);
            }
        }
        ERR_clear_error();
        res->positive_errno = (err == SSL_ERROR_SYSCALL) ? EIO : EACCES;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (SSL_version(c->ssl) != TLS1_3_VERSION) {
        res->error_detail = "TLS 1.3 required";
        res->positive_errno = EACCES;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (c->ctx->require_alpn_sunrpc) {
        const unsigned char *alpn = nullptr;
        unsigned int alpn_len = 0;
        SSL_get0_alpn_selected(c->ssl, &alpn, &alpn_len);
        if (alpn == nullptr || alpn_len != sizeof(KETTLES_ALPN_SUNRPC) - 1U ||
            memcmp(alpn, KETTLES_ALPN_SUNRPC, alpn_len) != 0) {
            res->error_detail = "ALPN sunrpc required";
            res->positive_errno = EACCES;
            TracyCZoneEnd(zone);
            return TLS_STEP_ERROR;
        }
    }

    const SSL_CIPHER *cipher = SSL_get_current_cipher(c->ssl);
    if (cipher == nullptr) {
        res->error_detail = "no negotiated cipher";
        res->positive_errno = EIO;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }
    enum Tls13CipherSuite suite = (enum Tls13CipherSuite)SSL_CIPHER_get_protocol_id(cipher);
    res->cipher_suite = suite;
    uint16_t gid = SSL_get_group_id(c->ssl);
    res->kex_group = gid != 0U ? SSL_get_group_name(gid) : nullptr;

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

    if (c->role == TLS_ROLE_SERVER) {
        X509 *peer = SSL_get1_peer_certificate(c->ssl);
        if (peer != nullptr) {
            unsigned int md_len = 0;
            if (X509_digest(peer, EVP_sha256(), res->peer_cert_sha256, &md_len) == 1 &&
                md_len == 32U) {
                res->has_peer_cert_hash = true;
            }
            res->peer_authenticated = true;
            X509_free(peer);
        }
    } else {
        res->peer_authenticated = true;
    }

    kdf_wipe_secrets(&c->secrets);
    TracyCZoneEnd(zone);
    return TLS_STEP_COMPLETE;
}

static const struct TlsBackendOps awslc_ops = {
    .name = "aws-lc",
    .supports_external_psk = false,
    .ctx_create = awslc_ctx_create,
    .ctx_destroy = awslc_ctx_destroy,
    .conn_create = awslc_conn_create,
    .conn_destroy = awslc_conn_destroy,
    .conn_step = awslc_conn_step,
};

const struct TlsBackendOps *kettles_tls_backend_ops(void)
{
    return &awslc_ops;
}

#include "profile.h"
#include "tls_backend.h"

#include <errno.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#include <stdlib.h>
#include <string.h>

struct TlsBackendCtx {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;

    mbedtls_x509_crt client_ca;
    mbedtls_x509_crl client_crl;
    mbedtls_x509_crt client_cert;
    mbedtls_pk_context client_key;
    bool has_client_ca;
    bool has_client_crl;
    bool has_client_cert;

    mbedtls_x509_crt server_ca;
    mbedtls_x509_crl server_crl;
    mbedtls_x509_crt server_cert;
    mbedtls_pk_context server_key;
    bool has_server_ca;
    bool has_server_crl;
    bool has_server_cert;

    mbedtls_ssl_config client_anon_conf;
    mbedtls_ssl_config client_mtls_conf;
    mbedtls_ssl_config server_conf;
    bool has_client_anon_conf;
    bool has_client_mtls_conf;
    bool has_server_conf;

    bool require_alpn_sunrpc;
};

struct TlsBackendConn {
    struct TlsBackendCtx *ctx;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config ephemeral_conf;
    mbedtls_x509_crt ephemeral_cert;
    mbedtls_pk_context ephemeral_key;
    bool has_ephemeral_conf;
    bool has_ephemeral_cert;

    struct TlsBuffer *cur_rx;
    struct TlsBuffer *cur_tx;
    struct Tls13AppSecrets secrets;

    enum TlsRole role;
    enum HandshakeAuthMode auth_mode;
    struct TlsPskEntry psks[KETTLES_MAX_PSKS];
    size_t num_psks;
    uint32_t matched_psk_serial;
};

static const char *alpn_sunrpc_protos[2] = {KETTLES_ALPN_SUNRPC, nullptr};

static int mbed_io_send(void *ctx, const unsigned char *buf, size_t len)
{
    struct TlsBackendConn *c = ctx;
    if (c == nullptr || c->cur_tx == nullptr) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    size_t space = c->cur_tx->cap - c->cur_tx->len;
    if (space == 0) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    size_t take = space < len ? space : len;
    memcpy(c->cur_tx->data + c->cur_tx->len, buf, take);
    c->cur_tx->len += take;
    return (int)take;
}

static int mbed_io_recv(void *ctx, unsigned char *buf, size_t len)
{
    struct TlsBackendConn *c = ctx;
    if (c == nullptr || c->cur_rx == nullptr) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    size_t avail = c->cur_rx->len - c->cur_rx->pos;
    if (avail == 0) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    size_t take = avail < len ? avail : len;
    memcpy(buf, c->cur_rx->data + c->cur_rx->pos, take);
    c->cur_rx->pos += take;
    return (int)take;
}

static void mbed_export_keys_cb(void *p_expkey, mbedtls_ssl_key_export_type type,
                                const unsigned char *secret, size_t secret_len,
                                const unsigned char client_random[32],
                                const unsigned char server_random[32],
                                mbedtls_tls_prf_types tls_prf_type)
{
    (void)client_random;
    (void)server_random;
    (void)tls_prf_type;
    struct TlsBackendConn *c = p_expkey;
    if (c == nullptr || secret == nullptr || secret_len > TLS13_MAX_SECRET_LEN) {
        return;
    }
    if (type == MBEDTLS_SSL_KEY_EXPORT_TLS1_3_CLIENT_APPLICATION_TRAFFIC_SECRET) {
        memcpy(c->secrets.client_traffic_secret, secret, secret_len);
        c->secrets.client_secret_len = (uint8_t)secret_len;
        c->secrets.has_client_secret = true;
    } else if (type == MBEDTLS_SSL_KEY_EXPORT_TLS1_3_SERVER_APPLICATION_TRAFFIC_SECRET) {
        memcpy(c->secrets.server_traffic_secret, secret, secret_len);
        c->secrets.server_secret_len = (uint8_t)secret_len;
        c->secrets.has_server_secret = true;
    }
}

static int mbed_psk_server_cb(void *p_info, mbedtls_ssl_context *ssl, const unsigned char *name,
                              size_t name_len)
{
    struct TlsBackendConn *c = p_info;
    if (c == nullptr || name == nullptr) {
        return -1;
    }
    for (size_t i = 0; i < c->num_psks; ++i) {
        const struct TlsPskEntry *e = &c->psks[i];
        if (e->identity_len == name_len && memcmp(e->identity, name, name_len) == 0) {
            if (mbedtls_ssl_set_hs_psk(ssl, e->secret, e->secret_len) != 0) {
                return -1;
            }
            c->matched_psk_serial = e->key_serial;
            return 0;
        }
    }
    return -1;
}

[[nodiscard]] static int configure_mbed_base(mbedtls_ssl_config *conf, struct TlsBackendCtx *ctx,
                                             int endpoint, int authmode)
{
    if (mbedtls_ssl_config_defaults(conf, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0) {
        return -EINVAL;
    }
    mbedtls_ssl_conf_min_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_rng(conf, mbedtls_ctr_drbg_random, &ctx->drbg);
    mbedtls_ssl_conf_authmode(conf, authmode);

#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_SRV_C)
    if (endpoint == MBEDTLS_SSL_IS_SERVER) {
        mbedtls_ssl_conf_new_session_tickets(conf, 0);
    }
#endif
#if defined(MBEDTLS_SSL_SESSION_TICKETS) && defined(MBEDTLS_SSL_CLI_C)
    if (endpoint == MBEDTLS_SSL_IS_CLIENT) {
        mbedtls_ssl_conf_tls13_enable_signal_new_session_tickets(
            conf, MBEDTLS_SSL_TLS1_3_SIGNAL_NEW_SESSION_TICKETS_DISABLED);
    }
#endif

    if (ctx->require_alpn_sunrpc) {
        if (mbedtls_ssl_conf_alpn_protocols(conf, alpn_sunrpc_protos) != 0) {
            return -EINVAL;
        }
    }
    return 0;
}

static void mbed_ctx_destroy(struct TlsBackendCtx *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    mbedtls_ssl_config_free(&ctx->client_anon_conf);
    if (ctx->has_client_mtls_conf) {
        mbedtls_ssl_config_free(&ctx->client_mtls_conf);
    }
    if (ctx->has_server_conf) {
        mbedtls_ssl_config_free(&ctx->server_conf);
    }
    mbedtls_x509_crt_free(&ctx->client_ca);
    mbedtls_x509_crl_free(&ctx->client_crl);
    mbedtls_x509_crt_free(&ctx->client_cert);
    mbedtls_pk_free(&ctx->client_key);
    mbedtls_x509_crt_free(&ctx->server_ca);
    mbedtls_x509_crl_free(&ctx->server_crl);
    mbedtls_x509_crt_free(&ctx->server_cert);
    mbedtls_pk_free(&ctx->server_key);
    mbedtls_ctr_drbg_free(&ctx->drbg);
    mbedtls_entropy_free(&ctx->entropy);
    free_sized(ctx, sizeof(*ctx));
}

static int mbed_ctx_create(const struct TlsBackendConfig cfg[restrict static 1],
                           struct TlsBackendCtx **out_ctx)
{
    *out_ctx = nullptr;
    if (psa_crypto_init() != PSA_SUCCESS) {
        return -EIO;
    }

    struct TlsBackendCtx *ctx = calloc(1, sizeof(*ctx));
    if (ctx == nullptr) {
        return -ENOMEM;
    }
    ctx->require_alpn_sunrpc = cfg->require_alpn_sunrpc;

    mbedtls_entropy_init(&ctx->entropy);
    mbedtls_ctr_drbg_init(&ctx->drbg);
    mbedtls_x509_crt_init(&ctx->client_ca);
    mbedtls_x509_crl_init(&ctx->client_crl);
    mbedtls_x509_crt_init(&ctx->client_cert);
    mbedtls_pk_init(&ctx->client_key);
    mbedtls_x509_crt_init(&ctx->server_ca);
    mbedtls_x509_crl_init(&ctx->server_crl);
    mbedtls_x509_crt_init(&ctx->server_cert);
    mbedtls_pk_init(&ctx->server_key);
    mbedtls_ssl_config_init(&ctx->client_anon_conf);
    mbedtls_ssl_config_init(&ctx->client_mtls_conf);
    mbedtls_ssl_config_init(&ctx->server_conf);

    static constexpr unsigned char pers[] = "kettles_mbedtls";
    if (mbedtls_ctr_drbg_seed(&ctx->drbg, mbedtls_entropy_func, &ctx->entropy, pers,
                              sizeof(pers) - 1U) != 0) {
        mbed_ctx_destroy(ctx);
        return -EIO;
    }

    if (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0') {
        if (mbedtls_x509_crt_parse_file(&ctx->client_ca, cfg->client_truststore) != 0) {
            mbed_ctx_destroy(ctx);
            return -ENOENT;
        }
        ctx->has_client_ca = true;
    }
    if (cfg->client_crl != nullptr && cfg->client_crl[0] != '\0') {
        if (mbedtls_x509_crl_parse_file(&ctx->client_crl, cfg->client_crl) != 0) {
            mbed_ctx_destroy(ctx);
            return -ENOENT;
        }
        ctx->has_client_crl = true;
    }

    bool has_client_cfg =
        (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0') ||
        (cfg->client_cert != nullptr && cfg->client_cert[0] != '\0');
    bool has_server_cfg = (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
                           cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0');
    int rc = 0;

    if (has_client_cfg || !has_server_cfg) {
        rc = configure_mbed_base(&ctx->client_anon_conf, ctx, MBEDTLS_SSL_IS_CLIENT,
                                 MBEDTLS_SSL_VERIFY_REQUIRED);
        if (rc != 0) {
            mbed_ctx_destroy(ctx);
            return rc;
        }
        if (ctx->has_client_ca) {
            mbedtls_ssl_conf_ca_chain(&ctx->client_anon_conf, &ctx->client_ca,
                                      ctx->has_client_crl ? &ctx->client_crl : nullptr);
        }
        ctx->has_client_anon_conf = true;
    }

    if (cfg->client_cert != nullptr && cfg->client_privkey != nullptr &&
        cfg->client_cert[0] != '\0' && cfg->client_privkey[0] != '\0') {
        if (mbedtls_x509_crt_parse_file(&ctx->client_cert, cfg->client_cert) != 0 ||
            mbedtls_pk_parse_keyfile(&ctx->client_key, cfg->client_privkey, nullptr,
                                     mbedtls_ctr_drbg_random, &ctx->drbg) != 0) {
            mbed_ctx_destroy(ctx);
            return -ENOENT;
        }
        ctx->has_client_cert = true;
        rc = configure_mbed_base(&ctx->client_mtls_conf, ctx, MBEDTLS_SSL_IS_CLIENT,
                                 MBEDTLS_SSL_VERIFY_REQUIRED);
        if (rc != 0 || mbedtls_ssl_conf_own_cert(&ctx->client_mtls_conf, &ctx->client_cert,
                                                 &ctx->client_key) != 0) {
            mbed_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
        if (ctx->has_client_ca) {
            mbedtls_ssl_conf_ca_chain(&ctx->client_mtls_conf, &ctx->client_ca,
                                      ctx->has_client_crl ? &ctx->client_crl : nullptr);
        }
        ctx->has_client_mtls_conf = true;
    }

    if (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
        cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0') {
        if (mbedtls_x509_crt_parse_file(&ctx->server_cert, cfg->server_cert) != 0 ||
            mbedtls_pk_parse_keyfile(&ctx->server_key, cfg->server_privkey, nullptr,
                                     mbedtls_ctr_drbg_random, &ctx->drbg) != 0) {
            mbed_ctx_destroy(ctx);
            return -ENOENT;
        }
        ctx->has_server_cert = true;
        if (cfg->server_truststore != nullptr && cfg->server_truststore[0] != '\0') {
            if (mbedtls_x509_crt_parse_file(&ctx->server_ca, cfg->server_truststore) != 0) {
                mbed_ctx_destroy(ctx);
                return -ENOENT;
            }
            ctx->has_server_ca = true;
        }
        if (cfg->server_crl != nullptr && cfg->server_crl[0] != '\0') {
            if (mbedtls_x509_crl_parse_file(&ctx->server_crl, cfg->server_crl) != 0) {
                mbed_ctx_destroy(ctx);
                return -ENOENT;
            }
            ctx->has_server_crl = true;
        }
        rc = configure_mbed_base(&ctx->server_conf, ctx, MBEDTLS_SSL_IS_SERVER,
                                 MBEDTLS_SSL_VERIFY_OPTIONAL);
        if (rc != 0 || mbedtls_ssl_conf_own_cert(&ctx->server_conf, &ctx->server_cert,
                                                 &ctx->server_key) != 0) {
            mbed_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
        if (ctx->has_server_ca) {
            mbedtls_ssl_conf_ca_chain(&ctx->server_conf, &ctx->server_ca,
                                      ctx->has_server_crl ? &ctx->server_crl : nullptr);
        }
        ctx->has_server_conf = true;
    }

    *out_ctx = ctx;
    return 0;
}

static void mbed_conn_destroy(struct TlsBackendConn *c)
{
    if (c == nullptr) {
        return;
    }
    kdf_wipe_secrets(&c->secrets);
    memset_explicit(c->psks, 0, sizeof(c->psks));
    mbedtls_ssl_free(&c->ssl);
    if (c->has_ephemeral_conf) {
        mbedtls_ssl_config_free(&c->ephemeral_conf);
    }
    if (c->has_ephemeral_cert) {
        mbedtls_x509_crt_free(&c->ephemeral_cert);
        mbedtls_pk_free(&c->ephemeral_key);
    }
    free_sized(c, sizeof(*c));
}

static int mbed_conn_create(struct TlsBackendCtx *ctx,
                            const struct TlsHandshakeParams params[restrict static 1],
                            struct TlsBackendConn **out_conn)
{
    *out_conn = nullptr;
    struct TlsBackendConn *c = calloc(1, sizeof(*c));
    if (c == nullptr) {
        return -ENOMEM;
    }
    c->ctx = ctx;
    c->role = params->role;
    c->auth_mode = params->auth_mode;
    mbedtls_ssl_init(&c->ssl);

    const mbedtls_ssl_config *use_conf = nullptr;

    if (params->auth_mode == HS_AUTH_PSK) {
        if (params->num_psks == 0 || params->psks == nullptr) {
            mbed_conn_destroy(c);
            return -ENOKEY;
        }
        size_t n = params->num_psks < KETTLES_MAX_PSKS ? params->num_psks : KETTLES_MAX_PSKS;
        memcpy(c->psks, params->psks, n * sizeof(struct TlsPskEntry));
        c->num_psks = n;

        mbedtls_ssl_config_init(&c->ephemeral_conf);
        c->has_ephemeral_conf = true;
        int ep = (params->role == TLS_ROLE_SERVER) ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT;
        if (configure_mbed_base(&c->ephemeral_conf, ctx, ep, MBEDTLS_SSL_VERIFY_NONE) != 0) {
            mbed_conn_destroy(c);
            return -EINVAL;
        }
        mbedtls_ssl_conf_tls13_key_exchange_modes(
            &c->ephemeral_conf, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL |
                                    MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK);
        if (params->role == TLS_ROLE_CLIENT) {
            const struct TlsPskEntry *e = &c->psks[0];
            if (mbedtls_ssl_conf_psk(&c->ephemeral_conf, e->secret, e->secret_len, e->identity,
                                     e->identity_len) != 0) {
                mbed_conn_destroy(c);
                return -EINVAL;
            }
            c->matched_psk_serial = e->key_serial;
        } else {
            mbedtls_ssl_conf_psk_cb(&c->ephemeral_conf, mbed_psk_server_cb, c);
        }
        use_conf = &c->ephemeral_conf;
    } else if (params->role == TLS_ROLE_SERVER) {
        if (!ctx->has_server_conf) {
            mbed_conn_destroy(c);
            return -ENOKEY;
        }
        use_conf = &ctx->server_conf;
    } else if (params->auth_mode == HS_AUTH_X509 && params->override_cert_pem != nullptr &&
               params->override_privkey_pem != nullptr) {
        mbedtls_ssl_config_init(&c->ephemeral_conf);
        mbedtls_x509_crt_init(&c->ephemeral_cert);
        mbedtls_pk_init(&c->ephemeral_key);
        c->has_ephemeral_conf = true;
        c->has_ephemeral_cert = true;

        /* mbedtls PEM parser requires trailing NUL byte included in length */
        if (mbedtls_x509_crt_parse(&c->ephemeral_cert,
                                   (const unsigned char *)params->override_cert_pem,
                                   params->override_cert_pem_len + 1U) != 0 ||
            mbedtls_pk_parse_key(&c->ephemeral_key,
                                 (const unsigned char *)params->override_privkey_pem,
                                 params->override_privkey_pem_len + 1U, nullptr, 0,
                                 mbedtls_ctr_drbg_random, &ctx->drbg) != 0 ||
            configure_mbed_base(&c->ephemeral_conf, ctx, MBEDTLS_SSL_IS_CLIENT,
                                MBEDTLS_SSL_VERIFY_REQUIRED) != 0 ||
            mbedtls_ssl_conf_own_cert(&c->ephemeral_conf, &c->ephemeral_cert, &c->ephemeral_key) !=
                0) {
            mbed_conn_destroy(c);
            return -ENOKEY;
        }
        if (ctx->has_client_ca) {
            mbedtls_ssl_conf_ca_chain(&c->ephemeral_conf, &ctx->client_ca,
                                      ctx->has_client_crl ? &ctx->client_crl : nullptr);
        }
        use_conf = &c->ephemeral_conf;
    } else if (params->auth_mode == HS_AUTH_X509) {
        if (!ctx->has_client_mtls_conf) {
            mbed_conn_destroy(c);
            return -ENOKEY;
        }
        use_conf = &ctx->client_mtls_conf;
    } else {
        if (!ctx->has_client_anon_conf) {
            mbed_conn_destroy(c);
            return -ENOKEY;
        }
        use_conf = &ctx->client_anon_conf;
    }

    if (mbedtls_ssl_setup(&c->ssl, use_conf) != 0) {
        mbed_conn_destroy(c);
        return -ENOMEM;
    }
    mbedtls_ssl_set_bio(&c->ssl, c, mbed_io_send, mbed_io_recv, nullptr);
    mbedtls_ssl_set_export_keys_cb(&c->ssl, mbed_export_keys_cb, c);

    if (params->role == TLS_ROLE_CLIENT && params->peername != nullptr &&
        params->peername[0] != '\0') {
        if (mbedtls_ssl_set_hostname(&c->ssl, params->peername) != 0) {
            mbed_conn_destroy(c);
            return -EINVAL;
        }
    }

    *out_conn = c;
    return 0;
}

static enum TlsStepStatus mbed_conn_step(struct TlsBackendConn *c,
                                         struct TlsBuffer rx[restrict static 1],
                                         struct TlsBuffer tx[restrict static 1],
                                         struct TlsHandshakeResult res[restrict static 1])
{
    TracyCZoneN(zone, "mbed_conn_step", true);
    *res = (struct TlsHandshakeResult){};

    c->cur_rx = rx;
    c->cur_tx = tx;
    int rc = mbedtls_ssl_handshake(&c->ssl);
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;

    if (rc != 0) {
        if (rc == MBEDTLS_ERR_SSL_WANT_READ) {
            TracyCZoneEnd(zone);
            return TLS_STEP_WANT_READ;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            TracyCZoneEnd(zone);
            return TLS_STEP_WANT_WRITE;
        }
        res->error_detail = "handshake failed";
        res->positive_errno = EACCES;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (mbedtls_ssl_get_version_number(&c->ssl) != MBEDTLS_SSL_VERSION_TLS1_3) {
        res->error_detail = "TLS 1.3 required";
        res->positive_errno = EACCES;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (c->ctx->require_alpn_sunrpc) {
        const char *alpn = mbedtls_ssl_get_alpn_protocol(&c->ssl);
        if (alpn == nullptr || strcmp(alpn, KETTLES_ALPN_SUNRPC) != 0) {
            res->error_detail = "ALPN sunrpc required";
            res->positive_errno = EACCES;
            TracyCZoneEnd(zone);
            return TLS_STEP_ERROR;
        }
    }

    /* Server-side VERIFY_OPTIONAL: reject if client presented an INVALID cert */
    if (c->auth_mode != HS_AUTH_PSK && c->role == TLS_ROLE_SERVER) {
        const mbedtls_x509_crt *peer = mbedtls_ssl_get_peer_cert(&c->ssl);
        if (peer != nullptr) {
            uint32_t vflags = mbedtls_ssl_get_verify_result(&c->ssl);
            if (vflags != 0) {
                res->error_detail = "certificate verification failed";
                res->positive_errno = EACCES;
                TracyCZoneEnd(zone);
                return TLS_STEP_ERROR;
            }
            kdf_sha256(peer->raw.p, peer->raw.len, res->peer_cert_sha256);
            res->has_peer_cert_hash = true;
            res->peer_authenticated = true;
        }
    } else if (c->auth_mode == HS_AUTH_PSK) {
        res->peer_authenticated = c->matched_psk_serial != 0;
        res->matched_psk_serial = c->matched_psk_serial;
    } else {
        res->peer_authenticated = true;
    }

    int csid = mbedtls_ssl_get_ciphersuite_id_from_ssl(&c->ssl);
    enum Tls13CipherSuite suite = (enum Tls13CipherSuite)(uint16_t)csid;
    res->cipher_suite = suite;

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

    kdf_wipe_secrets(&c->secrets);
    TracyCZoneEnd(zone);
    return TLS_STEP_COMPLETE;
}

static const struct TlsBackendOps mbed_ops = {
    .name = "mbedtls",
    .supports_external_psk = true,
    .ctx_create = mbed_ctx_create,
    .ctx_destroy = mbed_ctx_destroy,
    .conn_create = mbed_conn_create,
    .conn_destroy = mbed_conn_destroy,
    .conn_step = mbed_conn_step,
};

const struct TlsBackendOps *kettles_tls_backend_ops(void)
{
    return &mbed_ops;
}

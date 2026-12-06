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

struct TlsBackendCtx {
    SSL_CTX *client_anon_ctx;
    SSL_CTX *client_mtls_ctx;
    SSL_CTX *server_ctx;
    SSL_CTX *client_psk_ctx;
    SSL_CTX *server_psk_ctx;
    BIO_METHOD *bio_meth;
    bool require_alpn_sunrpc;
};

struct TlsBackendConn {
    struct TlsBackendCtx *ctx;
    SSL *ssl;
    struct TlsBuffer *cur_rx;
    struct TlsBuffer *cur_tx;
    struct Tls13AppSecrets secrets;
    enum TlsRole role;
    enum HandshakeAuthMode auth_mode;
    struct TlsPskEntry psks[KETTLES_MAX_PSKS];
    size_t num_psks;
    uint32_t matched_psk_serial;
};

static int ossl_bio_read_ex(BIO *b, char *data, size_t dlen, size_t *readbytes)
{
    struct TlsBackendConn *c = BIO_get_data(b);
    *readbytes = 0;
    BIO_clear_retry_flags(b);
    if (c == nullptr || c->cur_rx == nullptr) {
        BIO_set_retry_read(b);
        return 0;
    }
    size_t avail = c->cur_rx->len - c->cur_rx->pos;
    if (avail == 0) {
        BIO_set_retry_read(b);
        return 0;
    }
    size_t take = avail < dlen ? avail : dlen;
    memcpy(data, c->cur_rx->data + c->cur_rx->pos, take);
    c->cur_rx->pos += take;
    *readbytes = take;
    return 1;
}

static int ossl_bio_write_ex(BIO *b, const char *data, size_t dlen, size_t *written)
{
    struct TlsBackendConn *c = BIO_get_data(b);
    *written = 0;
    BIO_clear_retry_flags(b);
    if (c == nullptr || c->cur_tx == nullptr) {
        BIO_set_retry_write(b);
        return 0;
    }
    size_t space = c->cur_tx->cap - c->cur_tx->len;
    if (space == 0) {
        BIO_set_retry_write(b);
        return 0;
    }
    size_t take = space < dlen ? space : dlen;
    memcpy(c->cur_tx->data + c->cur_tx->len, data, take);
    c->cur_tx->len += take;
    *written = take;
    return 1;
}

static long ossl_bio_ctrl(BIO *b, int cmd, long num, void *ptr)
{
    (void)b;
    (void)num;
    (void)ptr;
    if (cmd == BIO_CTRL_FLUSH) {
        return 1;
    }
    return 0;
}

static void ossl_keylog_cb(const SSL *ssl, const char *line)
{
    struct TlsBackendConn *c = SSL_get_app_data(ssl);
    if (c != nullptr && line != nullptr) {
        kdf_parse_nss_keylog_line(line, strlen(line), &c->secrets);
    }
}

static int ossl_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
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

static int ossl_psk_use_session_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
                                   size_t *idlen, SSL_SESSION **sess)
{
    struct TlsBackendConn *c = SSL_get_app_data(ssl);
    if (c == nullptr || c->num_psks == 0) {
        return 0;
    }
    const struct TlsPskEntry *e = &c->psks[0];
    const SSL_CIPHER *cipher = (e->hmac_alg == TLS13_HASH_SHA384)
                                   ? SSL_CIPHER_find(ssl, (const unsigned char[]){0x13, 0x02})
                                   : SSL_CIPHER_find(ssl, (const unsigned char[]){0x13, 0x01});
    if (cipher == nullptr) {
        return 0;
    }
    if (md != nullptr && SSL_CIPHER_get_handshake_digest(cipher) != md) {
        return 1; /* skip mismatched hash */
    }
    SSL_SESSION *s = SSL_SESSION_new();
    if (s == nullptr) {
        return 0;
    }
    if (SSL_SESSION_set1_master_key(s, e->secret, e->secret_len) != 1 ||
        SSL_SESSION_set_cipher(s, cipher) != 1 ||
        SSL_SESSION_set_protocol_version(s, TLS1_3_VERSION) != 1) {
        SSL_SESSION_free(s);
        return 0;
    }
    *sess = s;
    *id = e->identity;
    *idlen = e->identity_len;
    c->matched_psk_serial = e->key_serial;
    return 1;
}

static int ossl_psk_find_session_cb(SSL *ssl, const unsigned char *identity, size_t identity_len,
                                    SSL_SESSION **sess)
{
    struct TlsBackendConn *c = SSL_get_app_data(ssl);
    if (c == nullptr) {
        return 0;
    }
    for (size_t i = 0; i < c->num_psks; ++i) {
        const struct TlsPskEntry *e = &c->psks[i];
        if (e->identity_len == identity_len && memcmp(e->identity, identity, identity_len) == 0) {
            const SSL_CIPHER *cipher =
                (e->hmac_alg == TLS13_HASH_SHA384)
                    ? SSL_CIPHER_find(ssl, (const unsigned char[]){0x13, 0x02})
                    : SSL_CIPHER_find(ssl, (const unsigned char[]){0x13, 0x01});
            if (cipher == nullptr) {
                return 0;
            }
            SSL_SESSION *s = SSL_SESSION_new();
            if (s == nullptr) {
                return 0;
            }
            if (SSL_SESSION_set1_master_key(s, e->secret, e->secret_len) != 1 ||
                SSL_SESSION_set_cipher(s, cipher) != 1 ||
                SSL_SESSION_set_protocol_version(s, TLS1_3_VERSION) != 1) {
                SSL_SESSION_free(s);
                return 0;
            }
            *sess = s;
            c->matched_psk_serial = e->key_serial;
            return 1;
        }
    }
    *sess = nullptr;
    return 1;
}

static bool is_ip_literal(const char *s)
{
    struct in_addr a4 = {};
    struct in6_addr a6 = {};
    return inet_pton(AF_INET, s, &a4) == 1 || inet_pton(AF_INET6, s, &a6) == 1;
}

[[nodiscard]] static int configure_ossl_ctx(SSL_CTX *sctx, const struct TlsBackendCtx *ctx,
                                            bool is_server, const char *truststore,
                                            const char *crl_path)
{
    if (SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION) != 1) {
        return -EINVAL;
    }
    /* Disable NewSessionTicket on server side to avoid 6.18 xprtsock drain bug.
     * Note: do NOT set SSL_OP_NO_TICKET, which also disables TLS 1.3 external PSK in OpenSSL. */
    if (SSL_CTX_set_num_tickets(sctx, 0) != 1) {
        return -EINVAL;
    }
    SSL_CTX_set_keylog_callback(sctx, ossl_keylog_cb);

    if (ctx->require_alpn_sunrpc) {
        if (is_server) {
            SSL_CTX_set_alpn_select_cb(sctx, ossl_alpn_select_cb, (void *)(uintptr_t)ctx);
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
    } else if (truststore != nullptr) {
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

static void ossl_ctx_destroy(struct TlsBackendCtx *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    SSL_CTX_free(ctx->client_anon_ctx);
    SSL_CTX_free(ctx->client_mtls_ctx);
    SSL_CTX_free(ctx->server_ctx);
    SSL_CTX_free(ctx->client_psk_ctx);
    SSL_CTX_free(ctx->server_psk_ctx);
    if (ctx->bio_meth != nullptr) {
        BIO_meth_free(ctx->bio_meth);
    }
    free_sized(ctx, sizeof(*ctx));
}

static int ossl_ctx_create(const struct TlsBackendConfig cfg[restrict static 1],
                           struct TlsBackendCtx **out_ctx)
{
    *out_ctx = nullptr;
    struct TlsBackendCtx *ctx = calloc(1, sizeof(*ctx));
    if (ctx == nullptr) {
        return -ENOMEM;
    }
    ctx->require_alpn_sunrpc = cfg->require_alpn_sunrpc;

    ctx->bio_meth = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "kettles_uring_bio");
    if (ctx->bio_meth == nullptr || BIO_meth_set_read_ex(ctx->bio_meth, ossl_bio_read_ex) != 1 ||
        BIO_meth_set_write_ex(ctx->bio_meth, ossl_bio_write_ex) != 1 ||
        BIO_meth_set_ctrl(ctx->bio_meth, ossl_bio_ctrl) != 1) {
        ossl_ctx_destroy(ctx);
        return -ENOMEM;
    }

    bool has_client_cfg =
        (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0') ||
        (cfg->client_cert != nullptr && cfg->client_cert[0] != '\0');
    bool has_server_cfg = (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
                           cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0');
    const char *c_trust = cfg->client_truststore != nullptr ? cfg->client_truststore : "";
    int rc = 0;

    if (has_client_cfg || !has_server_cfg) {
        ctx->client_anon_ctx = SSL_CTX_new(TLS_client_method());
        if (ctx->client_anon_ctx == nullptr) {
            ossl_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_ossl_ctx(ctx->client_anon_ctx, ctx, false, c_trust, cfg->client_crl);
        if (rc != 0) {
            ossl_ctx_destroy(ctx);
            return rc;
        }
        SSL_CTX_set_verify(ctx->client_anon_ctx, SSL_VERIFY_PEER, nullptr);
    }

    if (cfg->client_cert != nullptr && cfg->client_privkey != nullptr &&
        cfg->client_cert[0] != '\0' && cfg->client_privkey[0] != '\0') {
        ctx->client_mtls_ctx = SSL_CTX_new(TLS_client_method());
        if (ctx->client_mtls_ctx == nullptr) {
            ossl_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_ossl_ctx(ctx->client_mtls_ctx, ctx, false, c_trust, cfg->client_crl);
        if (rc != 0 ||
            SSL_CTX_use_certificate_chain_file(ctx->client_mtls_ctx, cfg->client_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx->client_mtls_ctx, cfg->client_privkey,
                                        SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx->client_mtls_ctx) != 1) {
            ossl_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
        SSL_CTX_set_verify(ctx->client_mtls_ctx, SSL_VERIFY_PEER, nullptr);
    }

    if (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
        cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0') {
        const char *s_trust = cfg->server_truststore != nullptr ? cfg->server_truststore : "";
        ctx->server_ctx = SSL_CTX_new(TLS_server_method());
        if (ctx->server_ctx == nullptr) {
            ossl_ctx_destroy(ctx);
            return -ENOMEM;
        }
        rc = configure_ossl_ctx(ctx->server_ctx, ctx, true, s_trust, cfg->server_crl);
        if (rc != 0 || SSL_CTX_use_certificate_chain_file(ctx->server_ctx, cfg->server_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx->server_ctx, cfg->server_privkey, SSL_FILETYPE_PEM) !=
                1 ||
            SSL_CTX_check_private_key(ctx->server_ctx) != 1) {
            ossl_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
        /* Request client cert optionally (no FAIL_IF_NO_PEER_CERT) -> supports both tls & mtls! */
        SSL_CTX_set_verify(ctx->server_ctx, SSL_VERIFY_PEER, nullptr);
    }

    /* External PSK contexts */
    ctx->client_psk_ctx = SSL_CTX_new(TLS_client_method());
    ctx->server_psk_ctx = SSL_CTX_new(TLS_server_method());
    if (ctx->client_psk_ctx == nullptr || ctx->server_psk_ctx == nullptr) {
        ossl_ctx_destroy(ctx);
        return -ENOMEM;
    }
    if (configure_ossl_ctx(ctx->client_psk_ctx, ctx, false, nullptr, nullptr) != 0 ||
        configure_ossl_ctx(ctx->server_psk_ctx, ctx, true, nullptr, nullptr) != 0) {
        ossl_ctx_destroy(ctx);
        return -EINVAL;
    }
    SSL_CTX_set_psk_use_session_callback(ctx->client_psk_ctx, ossl_psk_use_session_cb);
    SSL_CTX_set_psk_find_session_callback(ctx->server_psk_ctx, ossl_psk_find_session_cb);

    *out_ctx = ctx;
    return 0;
}

static void ossl_conn_destroy(struct TlsBackendConn *c)
{
    if (c == nullptr) {
        return;
    }
    kdf_wipe_secrets(&c->secrets);
    memset_explicit(c->psks, 0, sizeof(c->psks));
    if (c->ssl != nullptr) {
        SSL_free(c->ssl);
    }
    free_sized(c, sizeof(*c));
}

static int load_override_pem_into_ssl(SSL *ssl, const char *cert_pem, size_t cert_len,
                                      const char *key_pem, size_t key_len)
{
    BIO *cbio = BIO_new_mem_buf(cert_pem, (int)cert_len);
    BIO *kbio = BIO_new_mem_buf(key_pem, (int)key_len);
    if (cbio == nullptr || kbio == nullptr) {
        BIO_free(cbio);
        BIO_free(kbio);
        return -ENOMEM;
    }
    X509 *cert = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    int rc = -ENOKEY;
    if (cert != nullptr && pkey != nullptr && SSL_use_certificate(ssl, cert) == 1 &&
        SSL_use_PrivateKey(ssl, pkey) == 1 && SSL_check_private_key(ssl) == 1) {
        rc = 0;
    }
    X509_free(cert);
    EVP_PKEY_free(pkey);
    BIO_free(cbio);
    BIO_free(kbio);
    return rc;
}

static int ossl_conn_create(struct TlsBackendCtx *ctx,
                            const struct TlsHandshakeParams params[restrict static 1],
                            struct TlsBackendConn **out_conn)
{
    *out_conn = nullptr;
    SSL_CTX *use_ctx = nullptr;
    if (params->auth_mode == HS_AUTH_PSK) {
        if (params->num_psks == 0 || params->psks == nullptr) {
            return -ENOKEY;
        }
        use_ctx = (params->role == TLS_ROLE_SERVER) ? ctx->server_psk_ctx : ctx->client_psk_ctx;
    } else if (params->role == TLS_ROLE_SERVER) {
        if (ctx->server_ctx == nullptr) {
            return -ENOKEY;
        }
        use_ctx = ctx->server_ctx;
    } else if (params->auth_mode == HS_AUTH_X509 && params->override_cert_pem == nullptr) {
        if (ctx->client_mtls_ctx == nullptr) {
            return -ENOKEY;
        }
        use_ctx = ctx->client_mtls_ctx;
    } else {
        if (ctx->client_anon_ctx == nullptr) {
            return -ENOKEY;
        }
        use_ctx = ctx->client_anon_ctx;
    }

    struct TlsBackendConn *c = calloc(1, sizeof(*c));
    if (c == nullptr) {
        return -ENOMEM;
    }
    c->ctx = ctx;
    c->role = params->role;
    c->auth_mode = params->auth_mode;
    c->ssl = SSL_new(use_ctx);
    if (c->ssl == nullptr) {
        ossl_conn_destroy(c);
        return -ENOMEM;
    }

    if (params->role == TLS_ROLE_CLIENT && params->auth_mode == HS_AUTH_X509 &&
        params->override_cert_pem != nullptr && params->override_privkey_pem != nullptr) {
        int rc = load_override_pem_into_ssl(
            c->ssl, params->override_cert_pem, params->override_cert_pem_len,
            params->override_privkey_pem, params->override_privkey_pem_len);
        if (rc != 0) {
            ossl_conn_destroy(c);
            return rc;
        }
    }

    if (params->auth_mode == HS_AUTH_PSK) {
        size_t n = params->num_psks < KETTLES_MAX_PSKS ? params->num_psks : KETTLES_MAX_PSKS;
        memcpy(c->psks, params->psks, n * sizeof(struct TlsPskEntry));
        c->num_psks = n;

        bool has_sha256 = false;
        bool has_sha384 = false;
        for (size_t i = 0; i < n; ++i) {
            if (c->psks[i].hmac_alg == TLS13_HASH_SHA384) {
                has_sha384 = true;
            } else {
                has_sha256 = true;
            }
        }
        /* OpenSSL selects the TLS 1.3 cipher suite before matching PSKs and rejects a PSK
         * whose KDF digest does not match the selected cipher's handshake digest. */
        const char *suites = nullptr;
        if (has_sha256 && !has_sha384) {
            suites = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256";
        } else if (has_sha384 && !has_sha256) {
            suites = "TLS_AES_256_GCM_SHA384";
        }
        if (suites != nullptr && SSL_set_ciphersuites(c->ssl, suites) != 1) {
            ossl_conn_destroy(c);
            return -EINVAL;
        }
    }

    BIO *bio = BIO_new(ctx->bio_meth);
    if (bio == nullptr) {
        ossl_conn_destroy(c);
        return -ENOMEM;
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
    return 0;
}

static enum TlsStepStatus ossl_conn_step(struct TlsBackendConn *c,
                                         struct TlsBuffer rx[restrict static 1],
                                         struct TlsBuffer tx[restrict static 1],
                                         struct TlsHandshakeResult res[restrict static 1])
{
    TracyCZoneN(zone, "ossl_conn_step", true);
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
            unsigned long e = ERR_peek_last_error();
            if (e != 0UL) {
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
    long group_nid = SSL_get_negotiated_group(c->ssl);
    res->kex_group = group_nid > 0L ? SSL_group_to_name(c->ssl, (int)group_nid) : nullptr;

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

    if (c->auth_mode == HS_AUTH_PSK) {
        res->peer_authenticated = c->matched_psk_serial != 0;
        res->matched_psk_serial = c->matched_psk_serial;
    } else if (c->role == TLS_ROLE_SERVER) {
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

static const struct TlsBackendOps ossl_ops = {
    .name = "openssl",
    .supports_external_psk = true,
    .ctx_create = ossl_ctx_create,
    .ctx_destroy = ossl_ctx_destroy,
    .conn_create = ossl_conn_create,
    .conn_destroy = ossl_conn_destroy,
    .conn_step = ossl_conn_step,
};

const struct TlsBackendOps *kettles_tls_backend_ops(void)
{
    return &ossl_ops;
}

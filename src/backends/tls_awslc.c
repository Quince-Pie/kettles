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

#include <openssl/asn1.h>
#include <openssl/pool.h>
#include <openssl/sha.h>
#include <time.h>

/*
 * AWS-LC 5.14 backend (BoringSSL-derived with AWS AVX-512/VAES/SHA-NI assembly).
 *
 * Contract note: Upstream BoringSSL/AWS-LC intentionally omits raw RFC 8446
 * TLS 1.3 external PSK APIs (`supports_external_psk = false`). Full RFC 9289
 * X.509 server-auth (`xprtsec=tls`) and mutual TLS (`xprtsec=mtls`) are
 * supported and benchmarked here against s2n-tls, OpenSSL, GnuTLS, and mbedTLS.
 */

constexpr size_t AWSLC_ROLE_POOL_CAP = 128U;
constexpr size_t AWSLC_VERIFY_CACHE_CAP = 16U;
constexpr size_t AWSLC_VERIFY_MAX_CHAIN = 8U;
constexpr size_t AWSLC_PEERNAME_MAX = 256U;
constexpr size_t AWSLC_MAX_CERT_DER_LEN = 1048576U;
constexpr time_t AWSLC_VERIFY_CACHE_TTL_SEC = 60;

enum AwslcPoolKind : uint8_t {
    AWSLC_POOL_NONE = 0U,
    AWSLC_POOL_SERVER = 1U,
    AWSLC_POOL_CLIENT_ANON = 2U,
    AWSLC_POOL_CLIENT_MTLS = 3U,
};

struct AwslcVerifyCacheEntry {
    CRYPTO_BUFFER *certs[AWSLC_VERIFY_MAX_CHAIN];
    uint8_t leaf_sha256[32];
    time_t cached_at;
    time_t valid_until;
    size_t num_certs;
    uint16_t peername_len;
    bool valid;
    bool peername_is_ip;
    char peername[AWSLC_PEERNAME_MAX];
};

struct AwslcVerifyCache {
    struct AwslcVerifyCacheEntry entries[AWSLC_VERIFY_CACHE_CAP];
    size_t used;
    size_t last_hit;
    size_t next_slot;
};

struct TlsBackendCtx {
    SSL_CTX *client_anon_ctx;
    SSL_CTX *client_mtls_ctx;
    SSL_CTX *server_ctx;
    SSL_CTX *buf_client_anon_ctx;
    SSL_CTX *buf_client_mtls_ctx;
    SSL_CTX *buf_server_ctx;
    BIO_METHOD *bio_meth;
    struct TlsBackendConn *server_pool[AWSLC_ROLE_POOL_CAP];
    struct TlsBackendConn *client_anon_pool[AWSLC_ROLE_POOL_CAP];
    struct TlsBackendConn *client_mtls_pool[AWSLC_ROLE_POOL_CAP];
    size_t server_pool_len;
    size_t client_anon_pool_len;
    size_t client_mtls_pool_len;
    struct AwslcVerifyCache client_verify_cache;
    struct AwslcVerifyCache server_verify_cache;
    bool require_alpn_sunrpc;
};

struct TlsBackendConn {
    SSL *ssl;
    BIO *bio;
    struct TlsBuffer *cur_rx;
    struct TlsBuffer *cur_tx;
    struct TlsBackendCtx *ctx;
    int verify_err;
    enum TlsRole role;
    enum AwslcPoolKind pool_kind;
    bool secrets_dirty;
    bool has_peer_cert;
    bool handshake_completed;
    bool ssl_cleared;
    bool peername_is_ip;
    bool cached_peername_is_ip;
    uint16_t peername_len;
    uint16_t cached_peername_len;
    struct Tls13AppSecrets secrets;
    uint8_t peer_cert_sha256[32];
    char *peername_heap;
    size_t peername_heap_len;
    size_t peername_heap_cap;
    char cached_peername[AWSLC_PEERNAME_MAX];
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
    if (c == nullptr || line == nullptr) {
        return;
    }
    if (strncmp(line, "CLIENT_TRAFFIC_SECRET_0 ", 24U) != 0 &&
        strncmp(line, "SERVER_TRAFFIC_SECRET_0 ", 24U) != 0) {
        return;
    }
    kdf_parse_nss_keylog_line(line, strlen(line), &c->secrets);
    c->secrets_dirty = true;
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

static void awslc_keylog_cb_fast(const SSL *ssl, const char *line)
{
    if (line != nullptr && (strncmp(line, "CLIENT_TRAFFIC_SECRET_0 ", 24U) == 0 ||
                            strncmp(line, "SERVER_TRAFFIC_SECRET_0 ", 24U) == 0)) {
        awslc_keylog_cb(ssl, line);
    }
}

static void awslc_verify_entry_reset(struct AwslcVerifyCacheEntry *e)
{
    for (size_t i = 0U; i < e->num_certs; ++i) {
        CRYPTO_BUFFER_free(e->certs[i]);
        e->certs[i] = nullptr;
    }
    e->num_certs = 0U;
    e->valid = false;
}

static void awslc_verify_cache_clear(struct AwslcVerifyCache *cache)
{
    for (size_t i = 0U; i < AWSLC_VERIFY_CACHE_CAP; ++i) {
        awslc_verify_entry_reset(&cache->entries[i]);
    }
    cache->used = 0U;
    cache->last_hit = 0U;
    cache->next_slot = 0U;
}

static inline bool awslc_chain_matches(const struct AwslcVerifyCacheEntry *e,
                                       const STACK_OF(CRYPTO_BUFFER) * raw_chain, size_t num_certs)
{
    if (__builtin_expect(num_certs == 1U, 1)) {
        const CRYPTO_BUFFER *cb = sk_CRYPTO_BUFFER_value(raw_chain, 0U);
        if (__builtin_expect(cb == e->certs[0], 1)) {
            return true;
        }
        if (cb == nullptr) {
            return false;
        }
        size_t len = CRYPTO_BUFFER_len(cb);
        return len == CRYPTO_BUFFER_len(e->certs[0]) &&
               memcmp(CRYPTO_BUFFER_data(cb), CRYPTO_BUFFER_data(e->certs[0]), len) == 0;
    }
    for (size_t i = 0U; i < num_certs; ++i) {
        const CRYPTO_BUFFER *cb = sk_CRYPTO_BUFFER_value(raw_chain, i);
        if (__builtin_expect(cb == e->certs[i], 1)) {
            continue;
        }
        if (cb == nullptr) {
            return false;
        }
        size_t len = CRYPTO_BUFFER_len(cb);
        if (len != CRYPTO_BUFFER_len(e->certs[i]) ||
            memcmp(CRYPTO_BUFFER_data(cb), CRYPTO_BUFFER_data(e->certs[i]), len) != 0) {
            return false;
        }
    }
    return true;
}

static inline bool awslc_entry_matches(const struct AwslcVerifyCacheEntry *e,
                                       const STACK_OF(CRYPTO_BUFFER) * raw_chain, size_t num_certs,
                                       const struct TlsBackendConn *c, time_t now)
{
    return e->valid && e->num_certs == num_certs && e->peername_len == c->peername_len &&
           e->peername_is_ip == c->peername_is_ip && now >= e->cached_at && now < e->valid_until &&
           awslc_chain_matches(e, raw_chain, num_certs) &&
           (c->peername_len == 0U || memcmp(e->peername, c->cached_peername, c->peername_len) == 0);
}

static uint8_t awslc_alert_from_x509_err(int x509_err)
{
    switch (x509_err) {
    case X509_V_ERR_CERT_REVOKED:
        return SSL_AD_CERTIFICATE_REVOKED;
    case X509_V_ERR_CERT_NOT_YET_VALID:
    case X509_V_ERR_CERT_HAS_EXPIRED:
    case X509_V_ERR_CRL_NOT_YET_VALID:
    case X509_V_ERR_CRL_HAS_EXPIRED:
        return SSL_AD_CERTIFICATE_EXPIRED;
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT:
    case X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY:
    case X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT:
    case X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN:
    case X509_V_ERR_INVALID_CA:
    case X509_V_ERR_UNABLE_TO_GET_CRL:
        return SSL_AD_UNKNOWN_CA;
    case X509_V_ERR_OUT_OF_MEM:
        return SSL_AD_INTERNAL_ERROR;
    default:
        return SSL_AD_BAD_CERTIFICATE;
    }
}

static enum ssl_verify_result_t awslc_custom_verify_cb(SSL *ssl, uint8_t *out_alert)
{
    struct TlsBackendConn *c = SSL_get_app_data(ssl);
    if (__builtin_expect(c == nullptr || c->ctx == nullptr, 0)) {
        *out_alert = SSL_AD_INTERNAL_ERROR;
        return ssl_verify_invalid;
    }

    const STACK_OF(CRYPTO_BUFFER) *raw_chain = SSL_get0_peer_certificates(ssl);
    size_t num_certs = (raw_chain != nullptr) ? sk_CRYPTO_BUFFER_num(raw_chain) : 0U;
    if (__builtin_expect(num_certs == 0U, 0)) {
        *out_alert = SSL_AD_HANDSHAKE_FAILURE;
        return ssl_verify_invalid;
    }

    struct AwslcVerifyCache *cache =
        (c->role == TLS_ROLE_SERVER) ? &c->ctx->server_verify_cache : &c->ctx->client_verify_cache;
    time_t now = time(nullptr);
    bool cacheable_shape = (c->peername_heap == nullptr && num_certs <= AWSLC_VERIFY_MAX_CHAIN);
    if (__builtin_expect(cacheable_shape && cache->used > 0U, 1)) {
        size_t hint = cache->last_hit;
        if (__builtin_expect(hint < cache->used, 1)) {
            const struct AwslcVerifyCacheEntry *eh = &cache->entries[hint];
            if (__builtin_expect(awslc_entry_matches(eh, raw_chain, num_certs, c, now), 1)) {
                if (c->role == TLS_ROLE_SERVER) {
                    memcpy(c->peer_cert_sha256, eh->leaf_sha256, 32U);
                    c->has_peer_cert = true;
                }
                c->verify_err = X509_V_OK;
                return ssl_verify_ok;
            }
        }
        for (size_t i = 0U; i < cache->used; ++i) {
            if (i == hint) {
                continue;
            }
            const struct AwslcVerifyCacheEntry *e = &cache->entries[i];
            if (awslc_entry_matches(e, raw_chain, num_certs, c, now)) {
                cache->last_hit = i;
                if (c->role == TLS_ROLE_SERVER) {
                    memcpy(c->peer_cert_sha256, e->leaf_sha256, 32U);
                    c->has_peer_cert = true;
                }
                c->verify_err = X509_V_OK;
                return ssl_verify_ok;
            }
        }
    }

    const CRYPTO_BUFFER *leaf_buf = sk_CRYPTO_BUFFER_value(raw_chain, 0U);
    const uint8_t *leaf_der = (leaf_buf != nullptr) ? CRYPTO_BUFFER_data(leaf_buf) : nullptr;
    size_t leaf_len = (leaf_buf != nullptr) ? CRYPTO_BUFFER_len(leaf_buf) : 0U;
    if (leaf_der == nullptr || leaf_len == 0U || leaf_len > AWSLC_MAX_CERT_DER_LEN) {
        *out_alert = SSL_AD_BAD_CERTIFICATE;
        return ssl_verify_invalid;
    }

    X509 *leaf = nullptr;
    STACK_OF(X509) *chain_sk = sk_X509_new_null();
    X509_STORE_CTX *store_ctx = X509_STORE_CTX_new();
    if (chain_sk == nullptr || store_ctx == nullptr) {
        sk_X509_pop_free(chain_sk, X509_free);
        X509_STORE_CTX_free(store_ctx);
        *out_alert = SSL_AD_INTERNAL_ERROR;
        return ssl_verify_invalid;
    }

    for (size_t i = 0U; i < num_certs; ++i) {
        const CRYPTO_BUFFER *cb = sk_CRYPTO_BUFFER_value(raw_chain, i);
        const unsigned char *der_start = (cb != nullptr) ? CRYPTO_BUFFER_data(cb) : nullptr;
        size_t dlen = (cb != nullptr) ? CRYPTO_BUFFER_len(cb) : 0U;
        if (der_start == nullptr || dlen == 0U || dlen > AWSLC_MAX_CERT_DER_LEN) {
            X509_STORE_CTX_free(store_ctx);
            sk_X509_pop_free(chain_sk, X509_free);
            *out_alert = SSL_AD_BAD_CERTIFICATE;
            return ssl_verify_invalid;
        }
        const unsigned char *p = der_start;
        X509 *x = d2i_X509(nullptr, &p, (long)dlen);
        if (x == nullptr || p != der_start + dlen) {
            X509_free(x);
            X509_STORE_CTX_free(store_ctx);
            sk_X509_pop_free(chain_sk, X509_free);
            *out_alert = SSL_AD_BAD_CERTIFICATE;
            return ssl_verify_invalid;
        }
        if (sk_X509_push(chain_sk, x) == 0U) {
            X509_free(x);
            X509_STORE_CTX_free(store_ctx);
            sk_X509_pop_free(chain_sk, X509_free);
            *out_alert = SSL_AD_INTERNAL_ERROR;
            return ssl_verify_invalid;
        }
        if (i == 0U) {
            leaf = x;
        }
    }

    SSL_CTX *cur_sctx = SSL_get_SSL_CTX(ssl);
    bool is_buf_ctx =
        (cur_sctx == c->ctx->buf_server_ctx || cur_sctx == c->ctx->buf_client_anon_ctx ||
         cur_sctx == c->ctx->buf_client_mtls_ctx);
    SSL_CTX *x509_sctx = cur_sctx;
    if (is_buf_ctx) {
        if (c->role == TLS_ROLE_SERVER) {
            x509_sctx = c->ctx->server_ctx;
        } else {
            x509_sctx = (c->ctx->client_anon_ctx != nullptr) ? c->ctx->client_anon_ctx
                                                             : c->ctx->client_mtls_ctx;
        }
    }
    X509_STORE *store = (x509_sctx != nullptr) ? SSL_CTX_get_cert_store(x509_sctx) : nullptr;
    if (store == nullptr || X509_STORE_CTX_init(store_ctx, store, leaf, chain_sk) != 1) {
        X509_STORE_CTX_free(store_ctx);
        sk_X509_pop_free(chain_sk, X509_free);
        *out_alert = SSL_AD_INTERNAL_ERROR;
        return ssl_verify_invalid;
    }
    (void)X509_STORE_CTX_set_ex_data(store_ctx, SSL_get_ex_data_X509_STORE_CTX_idx(), ssl);
    if (X509_STORE_CTX_set_default(store_ctx, (c->role == TLS_ROLE_SERVER) ? "ssl_client"
                                                                           : "ssl_server") != 1) {
        X509_STORE_CTX_free(store_ctx);
        sk_X509_pop_free(chain_sk, X509_free);
        *out_alert = SSL_AD_INTERNAL_ERROR;
        return ssl_verify_invalid;
    }

    X509_VERIFY_PARAM *vpm = X509_STORE_CTX_get0_param(store_ctx);
    const X509_VERIFY_PARAM *src_vpm =
        is_buf_ctx ? SSL_CTX_get0_param(x509_sctx) : SSL_get0_param(ssl);
    if (src_vpm != nullptr && X509_VERIFY_PARAM_set1(vpm, src_vpm) != 1) {
        X509_STORE_CTX_free(store_ctx);
        sk_X509_pop_free(chain_sk, X509_free);
        *out_alert = SSL_AD_INTERNAL_ERROR;
        return ssl_verify_invalid;
    }

    if (c->role == TLS_ROLE_CLIENT) {
        const char *pname = (c->peername_heap != nullptr) ? c->peername_heap : c->cached_peername;
        size_t plen =
            (c->peername_heap != nullptr) ? c->peername_heap_len : (size_t)c->peername_len;
        if (plen > 0U) {
            int ok_param = c->peername_is_ip ? X509_VERIFY_PARAM_set1_ip_asc(vpm, pname)
                                             : X509_VERIFY_PARAM_set1_host(vpm, pname, plen);
            if (ok_param != 1) {
                X509_STORE_CTX_free(store_ctx);
                sk_X509_pop_free(chain_sk, X509_free);
                *out_alert = SSL_AD_INTERNAL_ERROR;
                return ssl_verify_invalid;
            }
        }
    }

    if (X509_verify_cert(store_ctx) != 1) {
        int verr = X509_STORE_CTX_get_error(store_ctx);
        c->verify_err = (verr != X509_V_OK) ? verr : X509_V_ERR_UNSPECIFIED;
        *out_alert = awslc_alert_from_x509_err(c->verify_err);
        X509_STORE_CTX_free(store_ctx);
        sk_X509_pop_free(chain_sk, X509_free);
        return ssl_verify_invalid;
    }

    time_t ttl = AWSLC_VERIFY_CACHE_TTL_SEC;
    bool can_cache = cacheable_shape;
    if (can_cache) {
        STACK_OF(X509) *vchain = X509_STORE_CTX_get0_chain(store_ctx);
        size_t vnum = (vchain != nullptr) ? sk_X509_num(vchain) : 0U;
        for (size_t i = 0U; i < vnum; ++i) {
            const X509 *vc = sk_X509_value(vchain, i);
            const ASN1_TIME *na = (vc != nullptr) ? X509_get0_notAfter(vc) : nullptr;
            int pday = 0;
            int psec = 0;
            if (na == nullptr || ASN1_TIME_diff(&pday, &psec, nullptr, na) != 1 || pday < 0 ||
                psec < 0) {
                can_cache = false;
                break;
            }
            if (pday == 0 && (time_t)psec < ttl) {
                ttl = (time_t)psec;
            }
        }
    }

    X509_STORE_CTX_free(store_ctx);
    sk_X509_pop_free(chain_sk, X509_free);

    uint8_t leaf_sha256[32];
    if (c->role == TLS_ROLE_SERVER) {
        (void)SHA256(leaf_der, leaf_len, leaf_sha256);
        memcpy(c->peer_cert_sha256, leaf_sha256, 32U);
        c->has_peer_cert = true;
    }
    c->verify_err = X509_V_OK;

    if (can_cache && ttl > 0) {
        size_t target = AWSLC_VERIFY_CACHE_CAP;
        for (size_t i = 0U; i < cache->used; ++i) {
            const struct AwslcVerifyCacheEntry *cur = &cache->entries[i];
            if (!cur->valid || now < cur->cached_at || now >= cur->valid_until) {
                target = i;
                break;
            }
        }
        if (target == AWSLC_VERIFY_CACHE_CAP) {
            if (cache->used < AWSLC_VERIFY_CACHE_CAP) {
                target = cache->used++;
            } else {
                target = cache->next_slot;
                cache->next_slot = (target + 1U) % AWSLC_VERIFY_CACHE_CAP;
            }
        }
        struct AwslcVerifyCacheEntry *dst = &cache->entries[target];
        awslc_verify_entry_reset(dst);
        for (size_t i = 0U; i < num_certs; ++i) {
            CRYPTO_BUFFER *cb = sk_CRYPTO_BUFFER_value(raw_chain, i);
            (void)CRYPTO_BUFFER_up_ref(cb);
            dst->certs[i] = cb;
        }
        if (c->role == TLS_ROLE_SERVER) {
            memcpy(dst->leaf_sha256, leaf_sha256, 32U);
        } else {
            memset(dst->leaf_sha256, 0, sizeof(dst->leaf_sha256));
        }
        dst->cached_at = now;
        dst->valid_until = now + ttl;
        dst->num_certs = num_certs;
        dst->peername_len = c->peername_len;
        dst->peername_is_ip = c->peername_is_ip;
        if (c->peername_len > 0U) {
            memcpy(dst->peername, c->cached_peername, (size_t)c->peername_len + 1U);
        } else {
            dst->peername[0] = '\0';
        }
        dst->valid = true;
        cache->last_hit = target;
    }

    return ssl_verify_ok;
}

[[nodiscard]] static int configure_awslc_buf_ctx(SSL_CTX *sctx, const struct TlsBackendCtx *ctx,
                                                 bool is_server)
{
    if (SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION) != 1) {
        return -EINVAL;
    }
    (void)SSL_CTX_set_num_tickets(sctx, 0);
    (void)SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);
    (void)SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF);
    (void)SSL_CTX_set_mode(sctx, SSL_MODE_RELEASE_BUFFERS);
    (void)SSL_CTX_set_quiet_shutdown(sctx, 1);
    if (!is_server) {
        if (SSL_CTX_set1_groups_list(sctx, "X25519MLKEM768") != 1) {
            ERR_clear_error();
        }
    }
    SSL_CTX_set_keylog_callback(sctx, awslc_keylog_cb_fast);
    SSL_CTX_set_custom_verify(sctx, SSL_VERIFY_PEER, awslc_custom_verify_cb);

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

    return 0;
}

[[nodiscard]] static int configure_awslc_ctx(SSL_CTX *sctx, const struct TlsBackendCtx *ctx,
                                             bool is_server, const char *truststore,
                                             const char *crl_path, X509_STORE *shared_store)
{
    if (SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(sctx, TLS1_3_VERSION) != 1) {
        return -EINVAL;
    }
    (void)SSL_CTX_set_num_tickets(sctx, 0);
    (void)SSL_CTX_set_options(sctx, SSL_OP_NO_TICKET);
    (void)SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF);
    (void)SSL_CTX_set_mode(sctx, SSL_MODE_RELEASE_BUFFERS);
    (void)SSL_CTX_set_quiet_shutdown(sctx, 1);
    SSL_CTX_set_keylog_callback(sctx, awslc_keylog_cb_fast);
    SSL_CTX_set_custom_verify(sctx, SSL_VERIFY_PEER, awslc_custom_verify_cb);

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

    if (shared_store != nullptr) {
        if (X509_STORE_up_ref(shared_store) != 1) {
            return -ENOMEM;
        }
        SSL_CTX_set_cert_store(sctx, shared_store);
        return 0;
    }

    if (truststore != nullptr && truststore[0] != '\0') {
        if (SSL_CTX_load_verify_locations(sctx, truststore, nullptr) != 1) {
            return -ENOENT;
        }
    } else if (!is_server) {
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

static void awslc_free_conn_raw(struct TlsBackendConn *c)
{
    if (c == nullptr) {
        return;
    }
    if (c->secrets_dirty) {
        kdf_wipe_secrets(&c->secrets);
        c->secrets_dirty = false;
    }
    if (c->peername_heap != nullptr) {
        free_sized(c->peername_heap, c->peername_heap_cap);
        c->peername_heap = nullptr;
        c->peername_heap_len = 0U;
        c->peername_heap_cap = 0U;
    }
    if (c->ssl != nullptr) {
        SSL_free(c->ssl);
        c->ssl = nullptr;
        c->bio = nullptr;
    }
    free_sized(c, sizeof(*c));
}

static void awslc_conn_destroy(struct TlsBackendConn *c)
{
    TracyCZoneN(zone, "awslc_conn_destroy", true);
    if (c == nullptr) {
        TracyCZoneEnd(zone);
        return;
    }
    if (c->secrets_dirty) {
        kdf_wipe_secrets(&c->secrets);
        c->secrets_dirty = false;
    }
    if (c->peername_heap != nullptr) {
        free_sized(c->peername_heap, c->peername_heap_cap);
        c->peername_heap = nullptr;
        c->peername_heap_len = 0U;
        c->peername_heap_cap = 0U;
    }
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;
    c->has_peer_cert = false;
    c->verify_err = X509_V_OK;
    c->peername_len = 0U;
    c->peername_is_ip = false;

    struct TlsBackendCtx *ctx = c->ctx;
    if (ctx != nullptr && c->ssl != nullptr && c->pool_kind != AWSLC_POOL_NONE) {
        struct TlsBackendConn **pool = nullptr;
        size_t *pool_len = nullptr;
        if (c->pool_kind == AWSLC_POOL_SERVER) {
            pool = ctx->server_pool;
            pool_len = &ctx->server_pool_len;
        } else if (c->pool_kind == AWSLC_POOL_CLIENT_ANON) {
            pool = ctx->client_anon_pool;
            pool_len = &ctx->client_anon_pool_len;
        } else if (c->pool_kind == AWSLC_POOL_CLIENT_MTLS) {
            pool = ctx->client_mtls_pool;
            pool_len = &ctx->client_mtls_pool_len;
        }
        if (pool != nullptr && *pool_len < AWSLC_ROLE_POOL_CAP) {
            if (!c->handshake_completed) {
                ERR_clear_error();
                if (SSL_clear(c->ssl) != 1) {
                    ERR_clear_error();
                    awslc_free_conn_raw(c);
                    TracyCZoneEnd(zone);
                    return;
                }
                c->ssl_cleared = true;
            } else {
                c->ssl_cleared = false;
            }
            c->handshake_completed = false;
            pool[(*pool_len)++] = c;
            TracyCZoneEnd(zone);
            return;
        }
    }

    awslc_free_conn_raw(c);
    TracyCZoneEnd(zone);
}

static struct TlsBackendConn *awslc_alloc_fresh_conn(struct TlsBackendCtx *ctx, SSL_CTX *use_ctx,
                                                     enum TlsRole role, enum AwslcPoolKind kind)
{
    SSL_CTX *actual_ctx = use_ctx;
    if (kind == AWSLC_POOL_SERVER && ctx->buf_server_ctx != nullptr) {
        actual_ctx = ctx->buf_server_ctx;
    } else if (kind == AWSLC_POOL_CLIENT_ANON && ctx->buf_client_anon_ctx != nullptr) {
        actual_ctx = ctx->buf_client_anon_ctx;
    } else if (kind == AWSLC_POOL_CLIENT_MTLS && ctx->buf_client_mtls_ctx != nullptr) {
        actual_ctx = ctx->buf_client_mtls_ctx;
    }

    struct TlsBackendConn *c = calloc(1U, sizeof(*c));
    if (c == nullptr) {
        return nullptr;
    }
    c->ctx = ctx;
    c->role = role;
    c->pool_kind = kind;
    c->ssl = SSL_new(actual_ctx);
    if (c->ssl == nullptr) {
        free_sized(c, sizeof(*c));
        return nullptr;
    }
    if (role == TLS_ROLE_SERVER) {
        SSL_set_accept_state(c->ssl);
    } else {
        SSL_set_connect_state(c->ssl);
    }
    BIO *bio = BIO_new(ctx->bio_meth);
    if (bio == nullptr) {
        SSL_free(c->ssl);
        free_sized(c, sizeof(*c));
        return nullptr;
    }
    BIO_set_data(bio, c);
    BIO_set_init(bio, 1);
    SSL_set_bio(c->ssl, bio, bio);
    c->bio = bio;
    SSL_set_app_data(c->ssl, c);
    return c;
}

static void awslc_warmup_single_ctx(struct TlsBackendCtx *ctx, SSL_CTX *sctx, enum TlsRole role,
                                    enum AwslcPoolKind kind)
{
    if (sctx == nullptr) {
        return;
    }
    struct TlsBackendConn *c = awslc_alloc_fresh_conn(ctx, sctx, role, kind);
    if (c == nullptr) {
        ERR_clear_error();
        return;
    }
    if (role == TLS_ROLE_CLIENT) {
        uint8_t tx_mem[4096];
        struct TlsBuffer rx = {};
        struct TlsBuffer tx = {};
        rx.data = (typeof(rx.data))tx_mem;
        tx.data = (typeof(tx.data))tx_mem;
        tx.cap = sizeof(tx_mem);
        SSL_set_connect_state(c->ssl);
        c->cur_rx = &rx;
        c->cur_tx = &tx;
        (void)SSL_do_handshake(c->ssl);
        c->cur_rx = nullptr;
        c->cur_tx = nullptr;
    } else {
        SSL_set_accept_state(c->ssl);
    }
    awslc_conn_destroy(c);
    ERR_clear_error();
}

static void awslc_warmup_ctx(struct TlsBackendCtx *ctx)
{
    SSL_CTX *cli_sctx =
        (ctx->client_mtls_ctx != nullptr) ? ctx->client_mtls_ctx : ctx->client_anon_ctx;
    enum AwslcPoolKind cli_kind =
        (ctx->client_mtls_ctx != nullptr) ? AWSLC_POOL_CLIENT_MTLS : AWSLC_POOL_CLIENT_ANON;

    if (ctx->server_ctx != nullptr && cli_sctx != nullptr) {
        struct TlsBackendConn *cli =
            awslc_alloc_fresh_conn(ctx, cli_sctx, TLS_ROLE_CLIENT, cli_kind);
        struct TlsBackendConn *srv =
            awslc_alloc_fresh_conn(ctx, ctx->server_ctx, TLS_ROLE_SERVER, AWSLC_POOL_SERVER);
        if (cli != nullptr && srv != nullptr) {
            uint8_t c2s_mem[16384];
            uint8_t s2c_mem[16384];
            struct TlsBuffer c2s = {};
            struct TlsBuffer s2c = {};
            c2s.data = (typeof(c2s.data))c2s_mem;
            c2s.cap = sizeof(c2s_mem);
            s2c.data = (typeof(s2c.data))s2c_mem;
            s2c.cap = sizeof(s2c_mem);

            SSL_set_connect_state(cli->ssl);
            SSL_set_accept_state(srv->ssl);

            bool cli_done = false;
            bool srv_done = false;
            for (int step = 0; step < 6 && (!cli_done || !srv_done); ++step) {
                if (!cli_done) {
                    cli->cur_rx = &s2c;
                    cli->cur_tx = &c2s;
                    int rc = SSL_do_handshake(cli->ssl);
                    cli->cur_rx = nullptr;
                    cli->cur_tx = nullptr;
                    if (s2c.pos == s2c.len) {
                        s2c.pos = 0U;
                        s2c.len = 0U;
                    }
                    if (rc == 1) {
                        cli_done = true;
                        cli->handshake_completed = true;
                    } else {
                        int err = SSL_get_error(cli->ssl, rc);
                        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                            break;
                        }
                    }
                }
                if (!srv_done) {
                    srv->cur_rx = &c2s;
                    srv->cur_tx = &s2c;
                    int rc = SSL_do_handshake(srv->ssl);
                    srv->cur_rx = nullptr;
                    srv->cur_tx = nullptr;
                    if (c2s.pos == c2s.len) {
                        c2s.pos = 0U;
                        c2s.len = 0U;
                    }
                    if (rc == 1) {
                        srv_done = true;
                        srv->handshake_completed = true;
                    } else {
                        int err = SSL_get_error(srv->ssl, rc);
                        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                            break;
                        }
                    }
                }
            }
        }
        awslc_conn_destroy(cli);
        awslc_conn_destroy(srv);
        if (ctx->client_mtls_ctx != nullptr && ctx->client_anon_ctx != nullptr) {
            awslc_warmup_single_ctx(ctx, ctx->client_anon_ctx, TLS_ROLE_CLIENT,
                                    AWSLC_POOL_CLIENT_ANON);
        }
        ERR_clear_error();
        return;
    }

    awslc_warmup_single_ctx(ctx, ctx->client_anon_ctx, TLS_ROLE_CLIENT, AWSLC_POOL_CLIENT_ANON);
    awslc_warmup_single_ctx(ctx, ctx->client_mtls_ctx, TLS_ROLE_CLIENT, AWSLC_POOL_CLIENT_MTLS);
    awslc_warmup_single_ctx(ctx, ctx->server_ctx, TLS_ROLE_SERVER, AWSLC_POOL_SERVER);
}

static void awslc_ctx_destroy(struct TlsBackendCtx *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    for (size_t i = 0U; i < ctx->server_pool_len; ++i) {
        awslc_free_conn_raw(ctx->server_pool[i]);
    }
    for (size_t i = 0U; i < ctx->client_anon_pool_len; ++i) {
        awslc_free_conn_raw(ctx->client_anon_pool[i]);
    }
    for (size_t i = 0U; i < ctx->client_mtls_pool_len; ++i) {
        awslc_free_conn_raw(ctx->client_mtls_pool[i]);
    }
    SSL_CTX_free(ctx->client_anon_ctx);
    SSL_CTX_free(ctx->client_mtls_ctx);
    SSL_CTX_free(ctx->server_ctx);
    if (ctx->bio_meth != nullptr) {
        BIO_meth_free(ctx->bio_meth);
    }
    free_sized(ctx, sizeof(*ctx));
}

static void awslc_ctx_destroy_fast(struct TlsBackendCtx *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    awslc_verify_cache_clear(&ctx->client_verify_cache);
    awslc_verify_cache_clear(&ctx->server_verify_cache);
    SSL_CTX_free(ctx->buf_client_anon_ctx);
    ctx->buf_client_anon_ctx = nullptr;
    SSL_CTX_free(ctx->buf_client_mtls_ctx);
    ctx->buf_client_mtls_ctx = nullptr;
    SSL_CTX_free(ctx->buf_server_ctx);
    ctx->buf_server_ctx = nullptr;
    awslc_ctx_destroy(ctx);
}

static bool awslc_opt_str_eq(const char *a, const char *b)
{
    bool a_empty = (a == nullptr || a[0] == '\0');
    bool b_empty = (b == nullptr || b[0] == '\0');
    if (a_empty && b_empty) {
        return true;
    }
    if (a_empty || b_empty) {
        return false;
    }
    return strcmp(a, b) == 0;
}

[[nodiscard]] static int awslc_load_cert_and_key(SSL_CTX *full_ctx, SSL_CTX *buf_ctx,
                                                 const char *cert_path, const char *key_path)
{
    BIO *cbio = BIO_new_file(cert_path, "r");
    if (cbio == nullptr) {
        ERR_clear_error();
        return -EINVAL;
    }
    BIO *kbio = BIO_new_file(key_path, "r");
    if (kbio == nullptr) {
        BIO_free(cbio);
        ERR_clear_error();
        return -EINVAL;
    }

    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr);
    BIO_free(kbio);
    if (pkey == nullptr) {
        BIO_free(cbio);
        ERR_clear_error();
        return -EINVAL;
    }

    constexpr size_t max_chain = 32U;
    CRYPTO_BUFFER *bufs[max_chain];
    size_t num_certs = 0U;
    int rc = 0;

    for (;;) {
        X509 *x = (num_certs == 0U) ? PEM_read_bio_X509_AUX(cbio, nullptr, nullptr, nullptr)
                                    : PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
        if (x == nullptr) {
            uint32_t err = (uint32_t)ERR_peek_last_error();
            if (num_certs > 0U && ERR_GET_LIB(err) == ERR_LIB_PEM &&
                ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
                ERR_clear_error();
                break;
            }
            ERR_clear_error();
            rc = -EINVAL;
            break;
        }
        if (num_certs >= max_chain) {
            X509_free(x);
            rc = -EINVAL;
            break;
        }
        if (num_certs == 0U) {
            if (SSL_CTX_use_certificate(full_ctx, x) != 1) {
                X509_free(x);
                rc = -EINVAL;
                break;
            }
        } else {
            if (X509_up_ref(x) != 1) {
                X509_free(x);
                rc = -ENOMEM;
                break;
            }
            if (SSL_CTX_add_extra_chain_cert(full_ctx, x) != 1) {
                X509_free(x);
                X509_free(x);
                rc = -EINVAL;
                break;
            }
        }
        unsigned char *der = nullptr;
        int der_len = i2d_X509(x, &der);
        X509_free(x);
        if (der_len <= 0 || der == nullptr) {
            OPENSSL_free(der);
            rc = -EINVAL;
            break;
        }
        bufs[num_certs] = CRYPTO_BUFFER_new(der, (size_t)der_len, nullptr);
        OPENSSL_free(der);
        if (bufs[num_certs] == nullptr) {
            rc = -ENOMEM;
            break;
        }
        ++num_certs;
    }
    BIO_free(cbio);

    if (rc == 0 && (num_certs == 0U || SSL_CTX_use_PrivateKey(full_ctx, pkey) != 1 ||
                    SSL_CTX_check_private_key(full_ctx) != 1 ||
                    SSL_CTX_set_chain_and_key(buf_ctx, bufs, num_certs, pkey, nullptr) != 1)) {
        ERR_clear_error();
        rc = -EINVAL;
    }

    for (size_t i = 0U; i < num_certs; ++i) {
        CRYPTO_BUFFER_free(bufs[i]);
    }
    EVP_PKEY_free(pkey);
    return rc;
}

static int awslc_ctx_create(const struct TlsBackendConfig cfg[restrict static 1],
                            struct TlsBackendCtx **out_ctx)
{
    *out_ctx = nullptr;
    struct TlsBackendCtx *ctx = calloc(1U, sizeof(*ctx));
    if (ctx == nullptr) {
        return -ENOMEM;
    }
    ctx->require_alpn_sunrpc = cfg->require_alpn_sunrpc;

    ctx->bio_meth = BIO_meth_new(BIO_TYPE_SOURCE_SINK, "kettles_awslc_bio");
    if (ctx->bio_meth == nullptr || BIO_meth_set_read(ctx->bio_meth, awslc_bio_read) != 1 ||
        BIO_meth_set_write(ctx->bio_meth, awslc_bio_write) != 1 ||
        BIO_meth_set_ctrl(ctx->bio_meth, awslc_bio_ctrl) != 1) {
        awslc_ctx_destroy_fast(ctx);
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
        ctx->buf_client_anon_ctx = SSL_CTX_new(TLS_with_buffers_method());
        if (ctx->client_anon_ctx == nullptr || ctx->buf_client_anon_ctx == nullptr) {
            awslc_ctx_destroy_fast(ctx);
            return -ENOMEM;
        }
        rc = configure_awslc_ctx(ctx->client_anon_ctx, ctx, false, cfg->client_truststore,
                                 cfg->client_crl, nullptr);
        if (rc == 0) {
            rc = configure_awslc_buf_ctx(ctx->buf_client_anon_ctx, ctx, false);
        }
        if (rc != 0) {
            awslc_ctx_destroy_fast(ctx);
            return rc;
        }
    }

    if (cfg->client_cert != nullptr && cfg->client_privkey != nullptr &&
        cfg->client_cert[0] != '\0' && cfg->client_privkey[0] != '\0') {
        ctx->client_mtls_ctx = SSL_CTX_new(TLS_client_method());
        ctx->buf_client_mtls_ctx = SSL_CTX_new(TLS_with_buffers_method());
        if (ctx->client_mtls_ctx == nullptr || ctx->buf_client_mtls_ctx == nullptr) {
            awslc_ctx_destroy_fast(ctx);
            return -ENOMEM;
        }
        X509_STORE *client_shared_store = (ctx->client_anon_ctx != nullptr)
                                              ? SSL_CTX_get_cert_store(ctx->client_anon_ctx)
                                              : nullptr;
        rc = configure_awslc_ctx(ctx->client_mtls_ctx, ctx, false, cfg->client_truststore,
                                 cfg->client_crl, client_shared_store);
        if (rc == 0) {
            rc = configure_awslc_buf_ctx(ctx->buf_client_mtls_ctx, ctx, false);
        }
        if (rc == 0) {
            rc = awslc_load_cert_and_key(ctx->client_mtls_ctx, ctx->buf_client_mtls_ctx,
                                         cfg->client_cert, cfg->client_privkey);
        }
        if (rc != 0) {
            awslc_ctx_destroy_fast(ctx);
            return rc;
        }
    }

    if (has_server_cfg) {
        ctx->server_ctx = SSL_CTX_new(TLS_server_method());
        ctx->buf_server_ctx = SSL_CTX_new(TLS_with_buffers_method());
        if (ctx->server_ctx == nullptr || ctx->buf_server_ctx == nullptr) {
            awslc_ctx_destroy_fast(ctx);
            return -ENOMEM;
        }
        X509_STORE *server_shared_store = nullptr;
        if (ctx->client_anon_ctx != nullptr && cfg->server_truststore != nullptr &&
            cfg->server_truststore[0] != '\0' && cfg->client_truststore != nullptr &&
            strcmp(cfg->server_truststore, cfg->client_truststore) == 0 &&
            awslc_opt_str_eq(cfg->server_crl, cfg->client_crl)) {
            server_shared_store = SSL_CTX_get_cert_store(ctx->client_anon_ctx);
        }
        rc = configure_awslc_ctx(ctx->server_ctx, ctx, true, cfg->server_truststore,
                                 cfg->server_crl, server_shared_store);
        if (rc == 0) {
            rc = configure_awslc_buf_ctx(ctx->buf_server_ctx, ctx, true);
        }
        if (rc == 0) {
            rc = awslc_load_cert_and_key(ctx->server_ctx, ctx->buf_server_ctx, cfg->server_cert,
                                         cfg->server_privkey);
        }
        if (rc != 0) {
            awslc_ctx_destroy_fast(ctx);
            return rc;
        }
    }

    awslc_warmup_ctx(ctx);
    *out_ctx = ctx;
    return 0;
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
    enum AwslcPoolKind pool_kind = AWSLC_POOL_NONE;
    struct TlsBackendConn **pool = nullptr;
    size_t *pool_len = nullptr;
    bool has_override = false;

    if (params->auth_mode == HS_AUTH_PSK) {
        err = -EOPNOTSUPP;
        goto fail;
    }

    has_override =
        (params->role == TLS_ROLE_CLIENT && params->auth_mode == HS_AUTH_X509 &&
         (params->override_cert_pem != nullptr || params->override_privkey_pem != nullptr));

    if (params->role == TLS_ROLE_SERVER) {
        if (ctx->server_ctx == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        use_ctx = ctx->server_ctx;
        pool_kind = AWSLC_POOL_SERVER;
        pool = ctx->server_pool;
        pool_len = &ctx->server_pool_len;
    } else if (params->auth_mode == HS_AUTH_X509 && !has_override) {
        if (ctx->client_mtls_ctx == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        use_ctx = ctx->client_mtls_ctx;
        pool_kind = AWSLC_POOL_CLIENT_MTLS;
        pool = ctx->client_mtls_pool;
        pool_len = &ctx->client_mtls_pool_len;
    } else {
        if (ctx->client_anon_ctx == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        use_ctx = ctx->client_anon_ctx;
        if (!has_override) {
            pool_kind = AWSLC_POOL_CLIENT_ANON;
            pool = ctx->client_anon_pool;
            pool_len = &ctx->client_anon_pool_len;
        }
    }

    if (pool != nullptr && *pool_len > 0U) {
        c = pool[--(*pool_len)];
        if (!c->ssl_cleared) {
            if (SSL_clear(c->ssl) != 1) {
                ERR_clear_error();
                c->pool_kind = AWSLC_POOL_NONE;
                err = -EIO;
                goto fail;
            }
        }
        c->ssl_cleared = false;
        c->handshake_completed = false;
        BIO_clear_retry_flags(c->bio);
    } else {
        c = awslc_alloc_fresh_conn(ctx, use_ctx, params->role, pool_kind);
        if (c == nullptr) {
            err = -ENOMEM;
            goto fail;
        }
    }

    c->cur_rx = nullptr;
    c->cur_tx = nullptr;
    c->verify_err = X509_V_OK;
    c->has_peer_cert = false;
    c->secrets_dirty = false;
    c->secrets.has_client_secret = false;
    c->secrets.has_server_secret = false;
    c->peername_len = 0U;
    c->peername_is_ip = false;

    if (has_override) {
        if (params->override_cert_pem == nullptr || params->override_privkey_pem == nullptr ||
            params->override_cert_pem_len == 0U || params->override_privkey_pem_len == 0U) {
            err = -ENOKEY;
            goto fail;
        }
        BIO *cbio = BIO_new_mem_buf(params->override_cert_pem, (int)params->override_cert_pem_len);
        BIO *kbio =
            BIO_new_mem_buf(params->override_privkey_pem, (int)params->override_privkey_pem_len);
        X509 *cert = cbio != nullptr ? PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr) : nullptr;
        EVP_PKEY *pkey =
            kbio != nullptr ? PEM_read_bio_PrivateKey(kbio, nullptr, nullptr, nullptr) : nullptr;
        bool ok = cert != nullptr && pkey != nullptr && SSL_use_certificate(c->ssl, cert) == 1 &&
                  SSL_use_PrivateKey(c->ssl, pkey) == 1 && SSL_check_private_key(c->ssl) == 1;
        if (ok) {
            for (;;) {
                X509 *extra = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr);
                if (extra == nullptr) {
                    ERR_clear_error();
                    break;
                }
                if (SSL_add0_chain_cert(c->ssl, extra) != 1) {
                    X509_free(extra);
                    ok = false;
                    break;
                }
            }
        }
        X509_free(cert);
        EVP_PKEY_free(pkey);
        BIO_free(cbio);
        BIO_free(kbio);
        if (!ok) {
            ERR_clear_error();
            err = -ENOKEY;
            goto fail;
        }
    }

    if (params->role == TLS_ROLE_SERVER) {
        SSL_set_accept_state(c->ssl);
    } else {
        SSL_set_connect_state(c->ssl);
        if (params->peername != nullptr && params->peername[0] != '\0') {
            size_t plen = strlen(params->peername);
            if (plen < AWSLC_PEERNAME_MAX) {
                bool is_ip = false;
                if (plen == (size_t)c->cached_peername_len &&
                    memcmp(params->peername, c->cached_peername, plen) == 0) {
                    is_ip = c->cached_peername_is_ip;
                } else {
                    is_ip = is_ip_literal(params->peername);
                    memcpy(c->cached_peername, params->peername, plen + 1U);
                    c->cached_peername_len = (uint16_t)plen;
                    c->cached_peername_is_ip = is_ip;
                }
                c->peername_len = (uint16_t)plen;
                c->peername_is_ip = is_ip;
                if (is_ip) {
                    (void)SSL_set_tlsext_host_name(c->ssl, nullptr);
                } else if (SSL_set_tlsext_host_name(c->ssl, c->cached_peername) != 1) {
                    err = -EINVAL;
                    goto fail;
                }
            } else {
                c->peername_heap_cap = plen + 1U;
                c->peername_heap = malloc(c->peername_heap_cap);
                if (c->peername_heap == nullptr) {
                    c->peername_heap_cap = 0U;
                    err = -ENOMEM;
                    goto fail;
                }
                memcpy(c->peername_heap, params->peername, plen + 1U);
                c->peername_heap_len = plen;
                c->peername_is_ip = is_ip_literal(c->peername_heap);
                if (c->peername_is_ip) {
                    (void)SSL_set_tlsext_host_name(c->ssl, nullptr);
                } else if (SSL_set_tlsext_host_name(c->ssl, c->peername_heap) != 1) {
                    err = -EINVAL;
                    goto fail;
                }
            }
        } else {
            (void)SSL_set_tlsext_host_name(c->ssl, nullptr);
        }
    }

    *out_conn = c;
    TracyCZoneEnd(zone);
    return 0;

fail:
    if (c != nullptr) {
        c->pool_kind = AWSLC_POOL_NONE;
        awslc_free_conn_raw(c);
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
        long vrc =
            (c->verify_err != X509_V_OK) ? (long)c->verify_err : SSL_get_verify_result(c->ssl);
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

    c->handshake_completed = true;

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
        if (c->has_peer_cert) {
            memcpy(res->peer_cert_sha256, c->peer_cert_sha256, 32U);
            res->has_peer_cert_hash = true;
            res->peer_authenticated = true;
        }
    } else {
        res->peer_authenticated = true;
    }

    kdf_wipe_secrets(&c->secrets);
    c->secrets_dirty = false;
    TracyCZoneEnd(zone);
    return TLS_STEP_COMPLETE;
}

static const struct TlsBackendOps awslc_ops = {
    .name = "aws-lc",
    .supports_external_psk = false,
    .ctx_create = awslc_ctx_create,
    .ctx_destroy = awslc_ctx_destroy_fast,
    .conn_create = awslc_conn_create,
    .conn_destroy = awslc_conn_destroy,
    .conn_step = awslc_conn_step,
};

const struct TlsBackendOps *kettles_tls_backend_ops(void)
{
    return &awslc_ops;
}

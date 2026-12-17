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

#include <time.h>

enum OsslPoolKind {
    POOL_CLIENT_ANON = 0,
    POOL_CLIENT_MTLS = 1,
    POOL_SERVER_X509 = 2,
    POOL_CLIENT_PSK_256 = 3,
    POOL_CLIENT_PSK_384 = 4,
    POOL_SERVER_PSK_256 = 5,
    POOL_SERVER_PSK_384 = 6,
    POOL_SERVER_PSK_ANY = 7,
    POOL_COUNT = 8,
};

static constexpr size_t OSSL_CERT_CACHE_SIZE = 16U;
static constexpr size_t OSSL_MAX_PER_POOL = 96U;
static constexpr size_t OSSL_MAX_TOTAL_POOLED = 192U;

static constexpr char OSSL_SUITES_ALL[] =
    "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256";
static constexpr char OSSL_SUITES_SHA256[] = "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256";
static constexpr char OSSL_SUITES_SHA384[] = "TLS_AES_256_GCM_SHA384";

static constexpr char OSSL_GROUPS_X509[] = "X25519MLKEM768:X25519:secp256r1:secp384r1";
static constexpr char OSSL_GROUPS_PSK[] = "X25519:secp256r1:secp384r1";

static constexpr char OSSL_SIGALGS_X509[] =
    "ecdsa_secp256r1_sha256:ed25519:rsa_pss_rsae_sha256:ecdsa_secp384r1_sha384:"
    "rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:ecdsa_secp521r1_sha512:ed448:"
    "rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:"
    "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512";
static constexpr char OSSL_SIGALGS_PSK[] = "ecdsa_secp256r1_sha256";

struct VerifiedCertEntry {
    uint8_t chain_sha256[32];
    char peername[256];
    time_t expire_ts;
    uint16_t chain_depth;
    uint16_t peername_len;
    bool peername_is_ip;
    bool valid;
};

struct TlsBackendCtx {
    SSL_CTX *client_anon_ctx;
    SSL_CTX *client_mtls_ctx;
    SSL_CTX *server_ctx;
    SSL_CTX *psk_ctxs[5]; /* 0..1: client 256/384; 2..4: server 256/384/any */
    const SSL_CIPHER *cipher_aes128_sha256;
    const SSL_CIPHER *cipher_aes256_sha384;
    BIO_METHOD *bio_meth;
    EVP_MD *sha256_md;
    EVP_MD_CTX *sha256_ctx;
    struct TlsBackendConn *pools[POOL_COUNT];
    size_t pool_counts[POOL_COUNT];
    size_t total_pooled;
    struct VerifiedCertEntry client_cert_cache[OSSL_CERT_CACHE_SIZE];
    struct VerifiedCertEntry server_cert_cache[OSSL_CERT_CACHE_SIZE];
    size_t client_cert_cache_next;
    size_t server_cert_cache_next;
    size_t client_cert_cache_mru;
    size_t server_cert_cache_mru;
    time_t client_crl_valid_until;
    time_t server_crl_valid_until;
    bool require_alpn_sunrpc;
    size_t active_conns;
    bool server_chain_built;
    bool client_mtls_chain_built;
    bool sha256_ctx_ready;
};

struct TlsBackendConn {
    struct TlsBackendCtx *ctx;
    SSL *ssl;
    BIO *bio;
    struct TlsBuffer *cur_rx;
    struct TlsBuffer *cur_tx;
    struct TlsBackendConn *pool_next;
    struct Tls13AppSecrets secrets;
    enum TlsRole role;
    enum HandshakeAuthMode auth_mode;
    int pool_kind;
    bool handshake_ok;
    bool psk_had_sni;
    bool is_active;
    union {
        struct {
            struct TlsPskEntry psks[KETTLES_MAX_PSKS];
            size_t num_psks;
            uint32_t matched_psk_serial;
        } psk;
        struct {
            char peername[256];
            uint8_t peer_cert_sha256[32];
            uint16_t peername_len;
            bool peername_is_ip;
            bool had_sni;
            bool had_host;
            bool had_ip;
            bool can_cache_verify;
            bool has_peer_cert_hash;
        } x509;
    } u;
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
        static constexpr size_t pfx_len = sizeof("CLIENT_TRAFFIC_SECRET_0 ") - 1U;
        if (strncmp(line, "CLIENT_TRAFFIC_SECRET_0 ", pfx_len) == 0 ||
            strncmp(line, "SERVER_TRAFFIC_SECRET_0 ", pfx_len) == 0) {
            kdf_parse_nss_keylog_line(line, strlen(line), &c->secrets);
        }
    }
}

static int ossl_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                               const unsigned char *in, unsigned int inlen, void *arg)
{
    (void)ssl;
    const struct TlsBackendCtx *ctx = arg;
    static constexpr unsigned char sunrpc_proto[7] = {6, 's', 'u', 'n', 'r', 'p', 'c'};
    if (inlen == 7U && memcmp(in, sunrpc_proto, 7U) == 0) {
        *out = sunrpc_proto + 1;
        *outlen = 6U;
        return SSL_TLSEXT_ERR_OK;
    }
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

static const SSL_CIPHER *lookup_psk_cipher(const struct TlsBackendCtx *ctx, SSL *ssl,
                                           enum Tls13HashAlg hmac_alg)
{
    if (hmac_alg == TLS13_HASH_SHA384) {
        return ctx->cipher_aes256_sha384 != nullptr
                   ? ctx->cipher_aes256_sha384
                   : SSL_CIPHER_find(ssl, (const unsigned char[]){0x13, 0x02});
    }
    return ctx->cipher_aes128_sha256 != nullptr
               ? ctx->cipher_aes128_sha256
               : SSL_CIPHER_find(ssl, (const unsigned char[]){0x13, 0x01});
}

static int ossl_psk_use_session_cb(SSL *ssl, const EVP_MD *md, const unsigned char **id,
                                   size_t *idlen, SSL_SESSION **sess)
{
    struct TlsBackendConn *c = SSL_get_app_data(ssl);
    if (c == nullptr || c->u.psk.num_psks == 0) {
        return 0;
    }
    const struct TlsBackendCtx *ctx = c->ctx;
    const struct TlsPskEntry *selected = nullptr;
    const SSL_CIPHER *selected_cipher = nullptr;

    for (size_t i = 0; i < c->u.psk.num_psks; ++i) {
        const struct TlsPskEntry *e = &c->u.psk.psks[i];
        const SSL_CIPHER *cipher = lookup_psk_cipher(ctx, ssl, e->hmac_alg);
        if (cipher == nullptr) {
            continue;
        }
        if (md != nullptr && SSL_CIPHER_get_handshake_digest(cipher) != md) {
            continue;
        }
        selected = e;
        selected_cipher = cipher;
        break;
    }

    if (selected == nullptr) {
        *sess = nullptr;
        return 1;
    }

    SSL_SESSION *s = SSL_SESSION_new();
    if (s == nullptr) {
        return 0;
    }
    if (SSL_SESSION_set1_master_key(s, selected->secret, selected->secret_len) != 1 ||
        SSL_SESSION_set_cipher(s, selected_cipher) != 1 ||
        SSL_SESSION_set_protocol_version(s, TLS1_3_VERSION) != 1) {
        SSL_SESSION_free(s);
        return 0;
    }
    *sess = s;
    *id = selected->identity;
    *idlen = selected->identity_len;
    c->u.psk.matched_psk_serial = selected->key_serial;
    return 1;
}

static int ossl_psk_find_session_cb(SSL *ssl, const unsigned char *identity, size_t identity_len,
                                    SSL_SESSION **sess)
{
    struct TlsBackendConn *c = SSL_get_app_data(ssl);
    if (c == nullptr) {
        return 0;
    }
    const struct TlsBackendCtx *ctx = c->ctx;
    for (size_t i = 0; i < c->u.psk.num_psks; ++i) {
        const struct TlsPskEntry *e = &c->u.psk.psks[i];
        if (e->identity_len == identity_len && memcmp(e->identity, identity, identity_len) == 0) {
            const SSL_CIPHER *cipher = lookup_psk_cipher(ctx, ssl, e->hmac_alg);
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
            c->u.psk.matched_psk_serial = e->key_serial;
            return 1;
        }
    }
    *sess = nullptr;
    return 1;
}

static bool parse_ip_literal(const char *s, uint8_t out_ip[static 16], size_t *out_len)
{
    if ((unsigned char)(s[0] - '0') <= 9U) {
        struct in_addr a4 = {};
        if (inet_pton(AF_INET, s, &a4) == 1) {
            memcpy(out_ip, &a4, 4U);
            *out_len = 4U;
            return true;
        }
    }
    if (strchr(s, ':') != nullptr) {
        struct in6_addr a6 = {};
        if (inet_pton(AF_INET6, s, &a6) == 1) {
            memcpy(out_ip, &a6, 16U);
            *out_len = 16U;
            return true;
        }
    }
    *out_len = 0U;
    return false;
}

static bool hash_x509_der(struct TlsBackendCtx *ctx, X509 *cert, uint8_t *stack_buf,
                          size_t stack_cap, uint8_t out_sha256[static 32])
{
    if (ctx->sha256_ctx == nullptr || ctx->sha256_md == nullptr) {
        return false;
    }
    int dlen = i2d_X509(cert, nullptr);
    if (dlen <= 0) {
        return false;
    }
    uint8_t *buf = (size_t)dlen <= stack_cap ? stack_buf : OPENSSL_malloc((size_t)dlen);
    if (buf == nullptr) {
        return false;
    }
    unsigned char *p = buf;
    int enc_len = i2d_X509(cert, &p);
    unsigned int md_len = 0U;
    const EVP_MD *md = ctx->sha256_ctx_ready ? nullptr : ctx->sha256_md;
    bool ok = enc_len == dlen && EVP_DigestInit_ex2(ctx->sha256_ctx, md, nullptr) == 1 &&
              EVP_DigestUpdate(ctx->sha256_ctx, buf, (size_t)dlen) == 1 &&
              EVP_DigestFinal_ex(ctx->sha256_ctx, out_sha256, &md_len) == 1 && md_len == 32U;
    if (ok) {
        ctx->sha256_ctx_ready = true;
    }
    if (buf != stack_buf) {
        OPENSSL_free(buf);
    }
    return ok;
}

static bool match_verified_cert_entry(const struct VerifiedCertEntry *e,
                                      const uint8_t chain_sha256[static 32], uint16_t chain_depth,
                                      const char *peername, uint16_t pname_len, bool pname_ip,
                                      time_t now)
{
    return e->valid && e->chain_depth == chain_depth && e->peername_len == pname_len &&
           e->peername_is_ip == pname_ip && now < e->expire_ts &&
           memcmp(e->chain_sha256, chain_sha256, 32U) == 0 &&
           (pname_len == 0U || memcmp(e->peername, peername, pname_len) == 0);
}

static int ossl_cert_verify_cb(X509_STORE_CTX *store_ctx, void *arg)
{
    struct TlsBackendCtx *ctx = arg;
    SSL *ssl = X509_STORE_CTX_get_ex_data(store_ctx, SSL_get_ex_data_X509_STORE_CTX_idx());
    struct TlsBackendConn *c = ssl != nullptr ? SSL_get_app_data(ssl) : nullptr;
    X509 *leaf = X509_STORE_CTX_get0_cert(store_ctx);

    if (ctx == nullptr || c == nullptr || leaf == nullptr || !c->u.x509.can_cache_verify ||
        ctx->sha256_ctx == nullptr || ctx->sha256_md == nullptr) {
        return X509_verify_cert(store_ctx);
    }

    uint8_t der_stack[4096];
    uint8_t leaf_sha256[32];
    if (!hash_x509_der(ctx, leaf, der_stack, sizeof(der_stack), leaf_sha256)) {
        return X509_verify_cert(store_ctx);
    }

    STACK_OF(X509) *untrusted = X509_STORE_CTX_get0_untrusted(store_ctx);
    int n_untrusted = untrusted != nullptr ? sk_X509_num(untrusted) : 0;
    uint16_t chain_depth = n_untrusted > 0 ? (uint16_t)n_untrusted : 1U;
    uint8_t chain_sha256[32];

    if (n_untrusted <= 1 && (n_untrusted == 0 || sk_X509_value(untrusted, 0) == leaf)) {
        memcpy(chain_sha256, leaf_sha256, 32U);
    } else {
        if (EVP_DigestInit_ex2(ctx->sha256_ctx, ctx->sha256_md, nullptr) != 1 ||
            EVP_DigestUpdate(ctx->sha256_ctx, leaf_sha256, 32U) != 1) {
            return X509_verify_cert(store_ctx);
        }
        for (int i = 0; i < n_untrusted; ++i) {
            X509 *xc = sk_X509_value(untrusted, i);
            if (xc == nullptr) {
                return X509_verify_cert(store_ctx);
            }
            if (i == 0 && xc == leaf) {
                continue;
            }
            int dlen = i2d_X509(xc, nullptr);
            if (dlen <= 0) {
                return X509_verify_cert(store_ctx);
            }
            uint8_t *buf =
                (size_t)dlen <= sizeof(der_stack) ? der_stack : OPENSSL_malloc((size_t)dlen);
            if (buf == nullptr) {
                return X509_verify_cert(store_ctx);
            }
            unsigned char *p = buf;
            int enc_len = i2d_X509(xc, &p);
            uint32_t ulen = (uint32_t)dlen;
            bool ok_upd = enc_len == dlen &&
                          EVP_DigestUpdate(ctx->sha256_ctx, &ulen, sizeof(ulen)) == 1 &&
                          EVP_DigestUpdate(ctx->sha256_ctx, buf, (size_t)dlen) == 1;
            if (buf != der_stack) {
                OPENSSL_free(buf);
            }
            if (!ok_upd) {
                return X509_verify_cert(store_ctx);
            }
        }
        unsigned int out_len = 0U;
        if (EVP_DigestFinal_ex(ctx->sha256_ctx, chain_sha256, &out_len) != 1 || out_len != 32U) {
            return X509_verify_cert(store_ctx);
        }
    }

    const bool is_server = (c->role == TLS_ROLE_SERVER);
    struct VerifiedCertEntry *cache = is_server ? ctx->server_cert_cache : ctx->client_cert_cache;
    size_t *mru_idx = is_server ? &ctx->server_cert_cache_mru : &ctx->client_cert_cache_mru;
    const uint16_t pname_len = is_server ? 0U : c->u.x509.peername_len;
    const bool pname_ip = is_server ? false : c->u.x509.peername_is_ip;
    const char *pname = c->u.x509.peername;
    time_t now = time(nullptr);

    size_t first = *mru_idx;
    if (match_verified_cert_entry(&cache[first], chain_sha256, chain_depth, pname, pname_len,
                                  pname_ip, now)) {
        X509_STORE_CTX_set_error(store_ctx, X509_V_OK);
        if (is_server) {
            memcpy(c->u.x509.peer_cert_sha256, leaf_sha256, 32U);
            c->u.x509.has_peer_cert_hash = true;
        }
        return 1;
    }

    for (size_t i = 0; i < OSSL_CERT_CACHE_SIZE; ++i) {
        if (i == first) {
            continue;
        }
        if (match_verified_cert_entry(&cache[i], chain_sha256, chain_depth, pname, pname_len,
                                      pname_ip, now)) {
            *mru_idx = i;
            X509_STORE_CTX_set_error(store_ctx, X509_V_OK);
            if (is_server) {
                memcpy(c->u.x509.peer_cert_sha256, leaf_sha256, 32U);
                c->u.x509.has_peer_cert_hash = true;
            }
            return 1;
        }
    }

    int ok = X509_verify_cert(store_ctx);
    if (ok != 1) {
        return ok;
    }

    if (is_server) {
        memcpy(c->u.x509.peer_cert_sha256, leaf_sha256, 32U);
        c->u.x509.has_peer_cert_hash = true;
    }

    time_t min_exp = is_server ? ctx->server_crl_valid_until : ctx->client_crl_valid_until;
    STACK_OF(X509) *vchain = X509_STORE_CTX_get0_chain(store_ctx);
    int nv = vchain != nullptr ? sk_X509_num(vchain) : 0;
    for (int i = 0; i < nv; ++i) {
        X509 *vc = sk_X509_value(vchain, i);
        const ASN1_TIME *na = vc != nullptr ? X509_get0_notAfter(vc) : nullptr;
        if (na == nullptr) {
            min_exp = 0;
            break;
        }
        int days = 0;
        int secs = 0;
        if (ASN1_TIME_diff(&days, &secs, nullptr, na) != 1 || days < 0 ||
            (days == 0 && secs <= 0)) {
            min_exp = 0;
            break;
        }
        if (days > 3650) {
            days = 3650;
        }
        time_t cexp = now + (time_t)days * (time_t)86400 + (time_t)secs;
        if (cexp < min_exp) {
            min_exp = cexp;
        }
    }

    if (min_exp > now) {
        size_t *next_idx = is_server ? &ctx->server_cert_cache_next : &ctx->client_cert_cache_next;
        size_t slot = *next_idx;
        *next_idx = (slot + 1U) % OSSL_CERT_CACHE_SIZE;
        *mru_idx = slot;
        struct VerifiedCertEntry *dst = &cache[slot];
        memcpy(dst->chain_sha256, chain_sha256, 32U);
        if (pname_len > 0U) {
            memcpy(dst->peername, pname, pname_len);
        }
        dst->peername[pname_len] = '\0';
        dst->expire_ts = min_exp;
        dst->chain_depth = chain_depth;
        dst->peername_len = pname_len;
        dst->peername_is_ip = pname_ip;
        dst->valid = true;
    }

    return 1;
}

static time_t compute_crl_valid_until(const char *crl_path)
{
    time_t now = time(nullptr);
    time_t far_future = now + (time_t)3650 * (time_t)86400;
    if (crl_path == nullptr || crl_path[0] == '\0') {
        return far_future;
    }
    BIO *bio = BIO_new_file(crl_path, "r");
    if (bio == nullptr) {
        ERR_clear_error();
        return 0;
    }
    time_t min_exp = far_future;
    bool found_any = false;
    X509_CRL *crl = nullptr;
    while ((crl = PEM_read_bio_X509_CRL(bio, nullptr, nullptr, nullptr)) != nullptr) {
        found_any = true;
        const ASN1_TIME *lu = X509_CRL_get0_lastUpdate(crl);
        if (lu != nullptr) {
            int ldays = 0;
            int lsecs = 0;
            if (ASN1_TIME_diff(&ldays, &lsecs, nullptr, lu) != 1 || ldays > 0 ||
                (ldays == 0 && lsecs > 0)) {
                min_exp = 0;
            }
        }
        const ASN1_TIME *nu = X509_CRL_get0_nextUpdate(crl);
        if (nu != nullptr && min_exp > 0) {
            int days = 0;
            int secs = 0;
            if (ASN1_TIME_diff(&days, &secs, nullptr, nu) != 1 || days < 0 ||
                (days == 0 && secs <= 0)) {
                min_exp = 0;
            } else {
                if (days > 3650) {
                    days = 3650;
                }
                time_t exp = now + (time_t)days * (time_t)86400 + (time_t)secs;
                if (exp < min_exp) {
                    min_exp = exp;
                }
            }
        }
        X509_CRL_free(crl);
    }
    ERR_clear_error();
    BIO_free(bio);
    return found_any ? min_exp : 0;
}

[[nodiscard]] static int configure_ossl_ctx(SSL_CTX *sctx, struct TlsBackendCtx *ctx,
                                            bool is_server, bool is_psk, const char *ciphersuites,
                                            bool server_cipher_pref, const char *truststore,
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
    (void)SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF);
    (void)SSL_CTX_clear_options(sctx, SSL_OP_ENABLE_MIDDLEBOX_COMPAT);

    uint64_t opts = SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_ENCRYPT_THEN_MAC |
                    SSL_OP_NO_ANTI_REPLAY;
#ifdef SSL_OP_DISABLE_TLSEXT_CA_NAMES
    opts |= SSL_OP_DISABLE_TLSEXT_CA_NAMES;
#endif
#ifdef SSL_OP_NO_TX_CERTIFICATE_COMPRESSION
    opts |= SSL_OP_NO_TX_CERTIFICATE_COMPRESSION;
#endif
#ifdef SSL_OP_NO_RX_CERTIFICATE_COMPRESSION
    opts |= SSL_OP_NO_RX_CERTIFICATE_COMPRESSION;
#endif
    if (!is_psk) {
        opts |= SSL_OP_NO_TICKET;
    }
    if (is_server && server_cipher_pref) {
        opts |= SSL_OP_CIPHER_SERVER_PREFERENCE;
    }
    (void)SSL_CTX_set_options(sctx, opts);
    (void)SSL_CTX_set_mode(sctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_NO_AUTO_CHAIN);
    (void)SSL_CTX_set_max_send_fragment(sctx, is_psk ? 2048L : 4096L);

    if (SSL_CTX_set_ciphersuites(sctx, ciphersuites) != 1) {
        return -EINVAL;
    }
    if (SSL_CTX_set_cipher_list(sctx, "") != 1) {
        ERR_clear_error();
    }
    if (SSL_CTX_set1_groups_list(sctx, is_psk ? OSSL_GROUPS_PSK : OSSL_GROUPS_X509) != 1) {
        return -EINVAL;
    }
    if (SSL_CTX_set1_sigalgs_list(sctx, is_psk ? OSSL_SIGALGS_PSK : OSSL_SIGALGS_X509) != 1) {
        ERR_clear_error();
    }

    SSL_CTX_set_keylog_callback(sctx, ossl_keylog_cb);

    if (ctx->require_alpn_sunrpc) {
        if (is_server) {
            SSL_CTX_set_alpn_select_cb(sctx, ossl_alpn_select_cb, ctx);
        } else {
            static constexpr unsigned char sunrpc_proto[7] = {6, 's', 'u', 'n', 'r', 'p', 'c'};
            if (SSL_CTX_set_alpn_protos(sctx, sunrpc_proto, sizeof(sunrpc_proto)) != 0) {
                return -EINVAL;
            }
        }
    }

    if (truststore != nullptr && truststore[0] != '\0') {
        if (SSL_CTX_load_verify_locations(sctx, truststore, nullptr) != 1) {
            ERR_clear_error();
            return -ENOENT;
        }
    } else if (truststore != nullptr) {
        (void)SSL_CTX_set_default_verify_paths(sctx);
    }

    if (crl_path != nullptr && crl_path[0] != '\0') {
        X509_STORE *store = SSL_CTX_get_cert_store(sctx);
        X509_LOOKUP *lookup = X509_STORE_add_lookup(store, X509_LOOKUP_file());
        if (lookup == nullptr || X509_load_crl_file(lookup, crl_path, X509_FILETYPE_PEM) <= 0) {
            ERR_clear_error();
            return -ENOENT;
        }
        (void)X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK);
    }

    if (!is_psk) {
        SSL_CTX_set_cert_verify_callback(sctx, ossl_cert_verify_cb, ctx);
    }

    return 0;
}

static void ossl_ctx_destroy(struct TlsBackendCtx *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    for (int k = 0; k < POOL_COUNT; ++k) {
        struct TlsBackendConn *c = ctx->pools[k];
        while (c != nullptr) {
            struct TlsBackendConn *next = c->pool_next;
            if (c->ssl != nullptr) {
                SSL_free(c->ssl);
            }
            free_sized(c, sizeof(*c));
            c = next;
        }
        ctx->pools[k] = nullptr;
        ctx->pool_counts[k] = 0U;
    }
    ctx->total_pooled = 0U;

    SSL_CTX_free(ctx->client_anon_ctx);
    SSL_CTX_free(ctx->client_mtls_ctx);
    SSL_CTX_free(ctx->server_ctx);
    for (size_t i = 0; i < 5U; ++i) {
        SSL_CTX_free(ctx->psk_ctxs[i]);
    }
    if (ctx->sha256_ctx != nullptr) {
        EVP_MD_CTX_free(ctx->sha256_ctx);
    }
    if (ctx->sha256_md != nullptr) {
        EVP_MD_free(ctx->sha256_md);
    }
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

    ctx->sha256_md = EVP_MD_fetch(nullptr, "SHA2-256", nullptr);
    ctx->sha256_ctx = EVP_MD_CTX_new();
    if (ctx->sha256_md == nullptr || ctx->sha256_ctx == nullptr) {
        ossl_ctx_destroy(ctx);
        return -ENOMEM;
    }

    ctx->client_crl_valid_until = compute_crl_valid_until(cfg->client_crl);
    ctx->server_crl_valid_until = compute_crl_valid_until(cfg->server_crl);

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
        rc = configure_ossl_ctx(ctx->client_anon_ctx, ctx, false, false, OSSL_SUITES_ALL, false,
                                c_trust, cfg->client_crl);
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
        rc = configure_ossl_ctx(ctx->client_mtls_ctx, ctx, false, false, OSSL_SUITES_ALL, false,
                                c_trust, cfg->client_crl);
        if (rc != 0 ||
            SSL_CTX_use_certificate_chain_file(ctx->client_mtls_ctx, cfg->client_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx->client_mtls_ctx, cfg->client_privkey,
                                        SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx->client_mtls_ctx) != 1) {
            ERR_clear_error();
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
        rc = configure_ossl_ctx(ctx->server_ctx, ctx, true, false, OSSL_SUITES_ALL, true, s_trust,
                                cfg->server_crl);
        if (rc != 0 || SSL_CTX_use_certificate_chain_file(ctx->server_ctx, cfg->server_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx->server_ctx, cfg->server_privkey, SSL_FILETYPE_PEM) !=
                1 ||
            SSL_CTX_check_private_key(ctx->server_ctx) != 1) {
            ERR_clear_error();
            ossl_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
        /* Request client cert optionally (no FAIL_IF_NO_PEER_CERT) -> supports both tls & mtls! */
        SSL_CTX_set_verify(ctx->server_ctx, SSL_VERIFY_PEER, nullptr);
    }

    /* External PSK contexts:
     * 0: client SHA-256, 1: client SHA-384,
     * 2: server SHA-256, 3: server SHA-384, 4: server mixed (client cipher preference). */
    static const struct {
        bool is_server;
        bool server_pref;
        const char *suites;
    } psk_specs[5] = {
        {false, false, OSSL_SUITES_SHA256}, {false, false, OSSL_SUITES_SHA384},
        {true, true, OSSL_SUITES_SHA256},   {true, true, OSSL_SUITES_SHA384},
        {true, false, OSSL_SUITES_ALL},
    };

    for (size_t i = 0; i < 5U; ++i) {
        ctx->psk_ctxs[i] =
            SSL_CTX_new(psk_specs[i].is_server ? TLS_server_method() : TLS_client_method());
        if (ctx->psk_ctxs[i] == nullptr) {
            ossl_ctx_destroy(ctx);
            return -ENOMEM;
        }
        if (configure_ossl_ctx(ctx->psk_ctxs[i], ctx, psk_specs[i].is_server, true,
                               psk_specs[i].suites, psk_specs[i].server_pref, nullptr,
                               nullptr) != 0) {
            ossl_ctx_destroy(ctx);
            return -EINVAL;
        }
        if (psk_specs[i].is_server) {
            SSL_CTX_set_psk_find_session_callback(ctx->psk_ctxs[i], ossl_psk_find_session_cb);
        } else {
            SSL_CTX_set_psk_use_session_callback(ctx->psk_ctxs[i], ossl_psk_use_session_cb);
        }
    }

    SSL *probe = SSL_new(ctx->psk_ctxs[4]);
    if (probe != nullptr) {
        ctx->cipher_aes128_sha256 = SSL_CIPHER_find(probe, (const unsigned char[]){0x13, 0x01});
        ctx->cipher_aes256_sha384 = SSL_CIPHER_find(probe, (const unsigned char[]){0x13, 0x02});
        SSL_free(probe);
    }

    *out_ctx = ctx;
    return 0;
}

static bool pools_are_incompatible(int active_kind, int other_kind)
{
    if (active_kind < 0 || active_kind == other_kind) {
        return false;
    }
    bool active_is_psk = (active_kind >= POOL_CLIENT_PSK_256);
    bool other_is_psk = (other_kind >= POOL_CLIENT_PSK_256);
    if (active_is_psk != other_is_psk) {
        return true;
    }
    if (!active_is_psk) {
        return (active_kind == POOL_CLIENT_ANON && other_kind == POOL_CLIENT_MTLS) ||
               (active_kind == POOL_CLIENT_MTLS && other_kind == POOL_CLIENT_ANON);
    }
    bool active_is_srv = (active_kind >= POOL_SERVER_PSK_256);
    bool other_is_srv = (other_kind >= POOL_SERVER_PSK_256);
    return active_is_srv == other_is_srv;
}

static bool pools_are_partners(int a, int b)
{
    if (a == b) {
        return true;
    }
    if ((a == POOL_CLIENT_ANON || a == POOL_CLIENT_MTLS) && b == POOL_SERVER_X509) {
        return true;
    }
    if (a == POOL_SERVER_X509 && (b == POOL_CLIENT_ANON || b == POOL_CLIENT_MTLS)) {
        return true;
    }
    if (a == POOL_CLIENT_PSK_256 && (b == POOL_SERVER_PSK_256 || b == POOL_SERVER_PSK_ANY)) {
        return true;
    }
    if (b == POOL_CLIENT_PSK_256 && (a == POOL_SERVER_PSK_256 || a == POOL_SERVER_PSK_ANY)) {
        return true;
    }
    if (a == POOL_CLIENT_PSK_384 && (b == POOL_SERVER_PSK_384 || b == POOL_SERVER_PSK_ANY)) {
        return true;
    }
    if (b == POOL_CLIENT_PSK_384 && (a == POOL_SERVER_PSK_384 || a == POOL_SERVER_PSK_ANY)) {
        return true;
    }
    return false;
}

static struct TlsBackendConn *evict_incompatible_conn(struct TlsBackendCtx *ctx, int pool_kind)
{
    if (pool_kind < 0 && ctx->active_conns + ctx->total_pooled < OSSL_MAX_TOTAL_POOLED) {
        return nullptr;
    }
    int best_k = -1;
    size_t best_count = (ctx->active_conns + ctx->total_pooled >= 8U) ? 0U : 1U;
    for (int k = 0; k < POOL_COUNT; ++k) {
        bool incompat = pools_are_incompatible(pool_kind, k) || !pools_are_partners(pool_kind, k);
        if (incompat && ctx->pool_counts[k] > best_count) {
            best_count = ctx->pool_counts[k];
            best_k = k;
        }
    }
    if (best_k < 0) {
        return nullptr;
    }
    struct TlsBackendConn *c = ctx->pools[best_k];
    ctx->pools[best_k] = c->pool_next;
    ctx->pool_counts[best_k]--;
    ctx->total_pooled--;
    if (c->ssl != nullptr) {
        SSL_free(c->ssl);
    }
    *c = (struct TlsBackendConn){};
    return c;
}

static void evict_one_other_pooled(struct TlsBackendCtx *ctx, int keep_kind)
{
    int best_k = -1;
    size_t best_count = 0U;
    for (int k = 0; k < POOL_COUNT; ++k) {
        if (k != keep_kind && ctx->pool_counts[k] > best_count) {
            best_count = ctx->pool_counts[k];
            best_k = k;
        }
    }
    if (best_k < 0) {
        return;
    }
    struct TlsBackendConn *victim = ctx->pools[best_k];
    ctx->pools[best_k] = victim->pool_next;
    ctx->pool_counts[best_k]--;
    ctx->total_pooled--;
    if (victim->ssl != nullptr) {
        SSL_free(victim->ssl);
    }
    free_sized(victim, sizeof(*victim));
}

static void ossl_conn_destroy_impl(struct TlsBackendConn *c)
{
    if (c == nullptr) {
        return;
    }
    struct TlsBackendCtx *ctx = c->ctx;
    if (c->is_active && ctx != nullptr) {
        ctx->active_conns--;
        c->is_active = false;
    }
    if (c->secrets.has_client_secret || c->secrets.has_server_secret) {
        kdf_wipe_secrets(&c->secrets);
    }
    if (c->auth_mode == HS_AUTH_PSK && c->u.psk.num_psks > 0U) {
        memset_explicit(c->u.psk.psks, 0, c->u.psk.num_psks * sizeof(struct TlsPskEntry));
        c->u.psk.num_psks = 0U;
        c->u.psk.matched_psk_serial = 0U;
    }
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;

    int kind = c->pool_kind;
    if (c->handshake_ok && kind >= 0 && kind < POOL_COUNT && ctx != nullptr && c->ssl != nullptr &&
        ctx->pool_counts[kind] < OSSL_MAX_PER_POOL) {
        (void)SSL_set_session(c->ssl, nullptr);
        if (c->auth_mode != HS_AUTH_PSK) {
            SSL_set_verify_result(c->ssl, X509_V_OK);
        }
        BIO *rbio = c->bio != nullptr ? c->bio : SSL_get_rbio(c->ssl);
        if (rbio != nullptr) {
            BIO_clear_retry_flags(rbio);
        }
        if (SSL_clear(c->ssl) == 1) {
            if (ctx->total_pooled >= OSSL_MAX_TOTAL_POOLED) {
                evict_one_other_pooled(ctx, kind);
            }
            if (ctx->total_pooled < OSSL_MAX_TOTAL_POOLED) {
                c->handshake_ok = false;
                c->pool_next = ctx->pools[kind];
                ctx->pools[kind] = c;
                ctx->pool_counts[kind]++;
                ctx->total_pooled++;
                return;
            }
        }
    }

    ERR_clear_error();
    if (c->ssl != nullptr) {
        SSL_free(c->ssl);
    }
    free_sized(c, sizeof(*c));
}

static void ossl_conn_destroy(struct TlsBackendConn *c)
{
    TracyCZoneN(zone, "ossl_conn_destroy", true);
    ossl_conn_destroy_impl(c);
    TracyCZoneEnd(zone);
}

static int load_override_pem_into_ssl(SSL *ssl, const char *cert_pem, size_t cert_len,
                                      const char *key_pem, size_t key_len)
{
    if (cert_len == 0U || key_len == 0U) {
        return -ENOKEY;
    }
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
        (void)SSL_clear_chain_certs(ssl);
        bool added_chain = false;
        X509 *extra = nullptr;
        while ((extra = PEM_read_bio_X509(cbio, nullptr, nullptr, nullptr)) != nullptr) {
            if (SSL_add1_chain_cert(ssl, extra) != 1) {
                X509_free(extra);
                break;
            }
            added_chain = true;
            X509_free(extra);
        }
        if (!added_chain) {
            (void)SSL_build_cert_chain(ssl, SSL_BUILD_CHAIN_FLAG_NO_ROOT |
                                                SSL_BUILD_CHAIN_FLAG_IGNORE_ERROR |
                                                SSL_BUILD_CHAIN_FLAG_CLEAR_ERROR);
        }
        rc = 0;
    }
    ERR_clear_error();
    X509_free(cert);
    EVP_PKEY_free(pkey);
    BIO_free(cbio);
    BIO_free(kbio);
    return rc;
}

static void configure_client_x509_peername(struct TlsBackendConn *c, const char *raw_peername,
                                           bool from_pool)
{
    const char *pn = raw_peername != nullptr ? raw_peername : "";
    size_t pn_len = strlen(pn);

    if (from_pool && c->u.x509.can_cache_verify && pn_len == c->u.x509.peername_len &&
        (pn_len == 0U || memcmp(pn, c->u.x509.peername, pn_len) == 0)) {
        return;
    }

    if (c->u.x509.had_sni) {
        (void)SSL_set_tlsext_host_name(c->ssl, nullptr);
        c->u.x509.had_sni = false;
    }
    if (c->u.x509.had_host) {
        (void)SSL_set1_host(c->ssl, nullptr);
        c->u.x509.had_host = false;
    }
    if (c->u.x509.had_ip) {
        (void)X509_VERIFY_PARAM_set1_ip(SSL_get0_param(c->ssl), nullptr, 0U);
        c->u.x509.had_ip = false;
    }

    if (pn_len == 0U) {
        c->u.x509.peername[0] = '\0';
        c->u.x509.peername_len = 0U;
        c->u.x509.peername_is_ip = false;
        c->u.x509.can_cache_verify = true;
        return;
    }

    uint8_t ip_buf[16];
    size_t ip_len = 0U;
    bool is_ip = parse_ip_literal(pn, ip_buf, &ip_len);
    if (is_ip) {
        (void)X509_VERIFY_PARAM_set1_ip(SSL_get0_param(c->ssl), ip_buf, ip_len);
        c->u.x509.had_ip = true;
    } else {
        (void)SSL_set_tlsext_host_name(c->ssl, pn);
        (void)SSL_set1_host(c->ssl, pn);
        c->u.x509.had_sni = true;
        c->u.x509.had_host = true;
    }

    if (pn_len < sizeof(c->u.x509.peername)) {
        memcpy(c->u.x509.peername, pn, pn_len + 1U);
        c->u.x509.peername_len = (uint16_t)pn_len;
        c->u.x509.peername_is_ip = is_ip;
        c->u.x509.can_cache_verify = true;
    } else {
        c->u.x509.peername[0] = '\0';
        c->u.x509.peername_len = 0U;
        c->u.x509.peername_is_ip = false;
        c->u.x509.can_cache_verify = false;
    }
}

static void ensure_ctx_cert_chain_built(SSL_CTX *sctx, bool *built_flag)
{
    if (*built_flag) {
        return;
    }
    *built_flag = true;
    if (SSL_CTX_get0_certificate(sctx) == nullptr) {
        return;
    }
    STACK_OF(X509) *chain = nullptr;
    if (SSL_CTX_get0_chain_certs(sctx, (void *)&chain) == 1 && chain != nullptr &&
        sk_X509_num(chain) > 0) {
        return;
    }
    (void)SSL_CTX_build_cert_chain(sctx, SSL_BUILD_CHAIN_FLAG_NO_ROOT |
                                             SSL_BUILD_CHAIN_FLAG_IGNORE_ERROR |
                                             SSL_BUILD_CHAIN_FLAG_CLEAR_ERROR);
    ERR_clear_error();
}

static int ossl_conn_create_impl(struct TlsBackendCtx *ctx,
                                 const struct TlsHandshakeParams params[restrict static 1],
                                 struct TlsBackendConn **out_conn)
{
    *out_conn = nullptr;
    SSL_CTX *use_ctx = nullptr;
    int pool_kind = -1;
    size_t n_psks = 0U;

    if (params->auth_mode == HS_AUTH_PSK) {
        if (params->num_psks == 0U || params->psks == nullptr) {
            return -ENOKEY;
        }
        n_psks = params->num_psks < KETTLES_MAX_PSKS ? params->num_psks : KETTLES_MAX_PSKS;
        if (params->role == TLS_ROLE_SERVER) {
            if (n_psks == 1U) {
                if (params->psks[0].hmac_alg == TLS13_HASH_SHA384) {
                    pool_kind = POOL_SERVER_PSK_384;
                    use_ctx = ctx->psk_ctxs[3];
                } else {
                    pool_kind = POOL_SERVER_PSK_256;
                    use_ctx = ctx->psk_ctxs[2];
                }
            } else {
                bool has_256 = false;
                bool has_384 = false;
                for (size_t i = 0; i < n_psks; ++i) {
                    if (params->psks[i].hmac_alg == TLS13_HASH_SHA384) {
                        has_384 = true;
                    } else {
                        has_256 = true;
                    }
                    if (has_256 && has_384) {
                        break;
                    }
                }
                if (has_256 && !has_384) {
                    pool_kind = POOL_SERVER_PSK_256;
                    use_ctx = ctx->psk_ctxs[2];
                } else if (has_384 && !has_256) {
                    pool_kind = POOL_SERVER_PSK_384;
                    use_ctx = ctx->psk_ctxs[3];
                } else {
                    pool_kind = POOL_SERVER_PSK_ANY;
                    use_ctx = ctx->psk_ctxs[4];
                }
            }
        } else {
            if (params->psks[0].hmac_alg == TLS13_HASH_SHA384) {
                pool_kind = POOL_CLIENT_PSK_384;
                use_ctx = ctx->psk_ctxs[1];
            } else {
                pool_kind = POOL_CLIENT_PSK_256;
                use_ctx = ctx->psk_ctxs[0];
            }
        }
        if (use_ctx == nullptr) {
            return -ENOKEY;
        }
    } else if (params->role == TLS_ROLE_SERVER) {
        if (ctx->server_ctx == nullptr) {
            return -ENOKEY;
        }
        ensure_ctx_cert_chain_built(ctx->server_ctx, &ctx->server_chain_built);
        use_ctx = ctx->server_ctx;
        pool_kind = POOL_SERVER_X509;
    } else if (params->auth_mode == HS_AUTH_X509) {
        bool has_ov_cert = (params->override_cert_pem != nullptr);
        bool has_ov_key = (params->override_privkey_pem != nullptr);
        if (has_ov_cert || has_ov_key) {
            if (!has_ov_cert || !has_ov_key || ctx->client_anon_ctx == nullptr) {
                return -ENOKEY;
            }
            use_ctx = ctx->client_anon_ctx;
            pool_kind = -1; /* never pool override credentials */
        } else {
            if (ctx->client_mtls_ctx == nullptr) {
                return -ENOKEY;
            }
            ensure_ctx_cert_chain_built(ctx->client_mtls_ctx, &ctx->client_mtls_chain_built);
            use_ctx = ctx->client_mtls_ctx;
            pool_kind = POOL_CLIENT_MTLS;
        }
    } else {
        if (ctx->client_anon_ctx == nullptr) {
            return -ENOKEY;
        }
        use_ctx = ctx->client_anon_ctx;
        pool_kind = POOL_CLIENT_ANON;
    }

    struct TlsBackendConn *c = nullptr;
    bool from_pool = false;

    if (pool_kind >= 0 && ctx->pools[pool_kind] != nullptr) {
        c = ctx->pools[pool_kind];
        ctx->pools[pool_kind] = c->pool_next;
        c->pool_next = nullptr;
        ctx->pool_counts[pool_kind]--;
        ctx->total_pooled--;
        from_pool = true;
    } else {
        c = evict_incompatible_conn(ctx, pool_kind);
        if (c == nullptr) {
            c = calloc(1, sizeof(*c));
            if (c == nullptr) {
                return -ENOMEM;
            }
        }
        c->ctx = ctx;
        c->pool_kind = pool_kind;
        c->ssl = SSL_new(use_ctx);
        if (c->ssl == nullptr) {
            ossl_conn_destroy(c);
            return -ENOMEM;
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
        c->bio = bio;
        if (params->role == TLS_ROLE_SERVER) {
            SSL_set_accept_state(c->ssl);
        } else {
            SSL_set_connect_state(c->ssl);
        }
    }

    c->role = params->role;
    c->auth_mode = params->auth_mode;
    c->handshake_ok = false;
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;

    if (pool_kind < 0) {
        int rc = load_override_pem_into_ssl(
            c->ssl, params->override_cert_pem, params->override_cert_pem_len,
            params->override_privkey_pem, params->override_privkey_pem_len);
        if (rc != 0) {
            ossl_conn_destroy(c);
            return rc;
        }
    }

    if (params->auth_mode == HS_AUTH_PSK) {
        memcpy(c->u.psk.psks, params->psks, n_psks * sizeof(struct TlsPskEntry));
        c->u.psk.num_psks = n_psks;
        c->u.psk.matched_psk_serial = 0U;
        if (params->role == TLS_ROLE_CLIENT) {
            if (params->peername != nullptr && params->peername[0] != '\0') {
                uint8_t ip_buf[16];
                size_t ip_len = 0U;
                if (!parse_ip_literal(params->peername, ip_buf, &ip_len)) {
                    (void)SSL_set_tlsext_host_name(c->ssl, params->peername);
                    c->psk_had_sni = true;
                } else if (c->psk_had_sni) {
                    (void)SSL_set_tlsext_host_name(c->ssl, nullptr);
                    c->psk_had_sni = false;
                }
            } else if (c->psk_had_sni) {
                (void)SSL_set_tlsext_host_name(c->ssl, nullptr);
                c->psk_had_sni = false;
            }
        }
    } else {
        c->u.x509.has_peer_cert_hash = false;
        if (params->role == TLS_ROLE_SERVER) {
            c->u.x509.can_cache_verify = true;
            c->u.x509.peername_len = 0U;
            c->u.x509.peername_is_ip = false;
        } else {
            configure_client_x509_peername(c, params->peername, from_pool);
        }
    }

    c->is_active = true;
    ctx->active_conns++;
    *out_conn = c;
    return 0;
}

static int ossl_conn_create(struct TlsBackendCtx *ctx,
                            const struct TlsHandshakeParams params[restrict static 1],
                            struct TlsBackendConn **out_conn)
{
    TracyCZoneN(zone, "ossl_conn_create", true);
    int rc = ossl_conn_create_impl(ctx, params, out_conn);
    TracyCZoneEnd(zone);
    return rc;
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
        unsigned int alpn_len = 0U;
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
        res->peer_authenticated = c->u.psk.matched_psk_serial != 0U;
        res->matched_psk_serial = c->u.psk.matched_psk_serial;
    } else if (c->role == TLS_ROLE_SERVER) {
        X509 *peer = SSL_get0_peer_certificate(c->ssl);
        if (peer != nullptr) {
            res->peer_authenticated = true;
            if (c->u.x509.has_peer_cert_hash) {
                memcpy(res->peer_cert_sha256, c->u.x509.peer_cert_sha256, 32U);
                res->has_peer_cert_hash = true;
            } else {
                uint8_t der_stack[4096];
                if (hash_x509_der(c->ctx, peer, der_stack, sizeof(der_stack),
                                  res->peer_cert_sha256)) {
                    res->has_peer_cert_hash = true;
                }
            }
        }
    } else {
        res->peer_authenticated = true;
    }

    kdf_wipe_secrets(&c->secrets);
    c->handshake_ok = true;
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

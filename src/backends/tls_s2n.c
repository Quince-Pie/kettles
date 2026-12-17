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
constexpr size_t S2N_PSK_CACHE_SETS = 8;
constexpr size_t S2N_PSK_CACHE_WAYS = 2;
constexpr size_t S2N_SLAB_CLASSES = 12;
constexpr uint8_t S2N_SLAB_CLASS_CAP = 16U;
constexpr size_t S2N_LARGE_CACHE_CAP = 8;

static constexpr uint32_t S2N_SLAB_SIZES[S2N_SLAB_CLASSES] = {
    64U, 128U, 192U, 256U, 384U, 512U, 768U, 1024U, 1536U, 2048U, 3072U, 4096U,
};

struct S2nSlabNode {
    struct S2nSlabNode *next;
};

struct S2nLargeSlot {
    void *ptr;
    uint32_t size;
};

struct S2nSlabState {
    struct S2nSlabNode *heads[S2N_SLAB_CLASSES];
    uint8_t counts[S2N_SLAB_CLASSES];
    struct S2nLargeSlot large[S2N_LARGE_CACHE_CAP];
    size_t large_len;
};

static struct S2nSlabState s2n_slab = {};
static size_t s2n_active_ctx_count = 0;
static bool s2n_initialized = false;

static inline size_t s2n_slab_class_for_req(uint32_t sz)
{
    if (sz <= 256U) {
        return (size_t)((sz - 1U) >> 6);
    }
    if (sz <= 1024U) {
        if (sz <= 512U) {
            return sz <= 384U ? 4U : 5U;
        }
        return sz <= 768U ? 6U : 7U;
    }
    if (sz <= 2048U) {
        return sz <= 1536U ? 8U : 9U;
    }
    return sz <= 3072U ? 10U : 11U;
}

static void s2n_slab_drain(void)
{
    for (size_t cls = 0; cls < S2N_SLAB_CLASSES; ++cls) {
        struct S2nSlabNode *node = s2n_slab.heads[cls];
        while (node != nullptr) {
            struct S2nSlabNode *next = node->next;
            free(node);
            node = next;
        }
        s2n_slab.heads[cls] = nullptr;
        s2n_slab.counts[cls] = 0U;
    }
    for (size_t i = 0; i < s2n_slab.large_len; ++i) {
        free(s2n_slab.large[i].ptr);
    }
    s2n_slab.large_len = 0;
}

static int s2n_mem_init_cb(void)
{
    return S2N_SUCCESS;
}

static int s2n_mem_cleanup_cb(void)
{
    s2n_slab_drain();
    return S2N_SUCCESS;
}

static int s2n_mem_malloc_cb(void **ptr, uint32_t requested, uint32_t *allocated)
{
    uint32_t sz = requested > 0U ? requested : 1U;
    if (sz <= 4096U) {
        size_t cls = s2n_slab_class_for_req(sz);
        uint32_t alloc_sz = S2N_SLAB_SIZES[cls];
        struct S2nSlabNode *node = s2n_slab.heads[cls];
        if (node != nullptr) {
            s2n_slab.heads[cls] = node->next;
            s2n_slab.counts[cls]--;
            *ptr = node;
            *allocated = alloc_sz;
            return S2N_SUCCESS;
        }
        void *p = malloc((size_t)alloc_sz);
        if (p == nullptr) {
            return S2N_FAILURE;
        }
        *ptr = p;
        *allocated = alloc_sz;
        return S2N_SUCCESS;
    }
    if (sz <= 32768U) {
        for (size_t i = s2n_slab.large_len; i > 0U; --i) {
            size_t idx = i - 1U;
            if (s2n_slab.large[idx].size == sz) {
                void *p = s2n_slab.large[idx].ptr;
                s2n_slab.large_len--;
                if (idx < s2n_slab.large_len) {
                    s2n_slab.large[idx] = s2n_slab.large[s2n_slab.large_len];
                }
                *ptr = p;
                *allocated = sz;
                return S2N_SUCCESS;
            }
        }
    }
    void *p = malloc((size_t)sz);
    if (p == nullptr) {
        return S2N_FAILURE;
    }
    *ptr = p;
    *allocated = sz;
    return S2N_SUCCESS;
}

static int s2n_mem_free_cb(void *ptr, uint32_t size)
{
    if (ptr == nullptr) {
        return S2N_SUCCESS;
    }
    if (size >= 64U && size <= 4096U) {
        size_t cls = s2n_slab_class_for_req(size);
        if (S2N_SLAB_SIZES[cls] == size && s2n_slab.counts[cls] < S2N_SLAB_CLASS_CAP) {
            struct S2nSlabNode *node = ptr;
            node->next = s2n_slab.heads[cls];
            s2n_slab.heads[cls] = node;
            s2n_slab.counts[cls]++;
            return S2N_SUCCESS;
        }
    } else if (size > 4096U && size <= 32768U) {
        if (s2n_slab.large_len == S2N_LARGE_CACHE_CAP) {
            free(s2n_slab.large[0].ptr);
            memmove(&s2n_slab.large[0], &s2n_slab.large[1],
                    (S2N_LARGE_CACHE_CAP - 1U) * sizeof(s2n_slab.large[0]));
            s2n_slab.large_len = S2N_LARGE_CACHE_CAP - 1U;
        }
        s2n_slab.large[s2n_slab.large_len++] = (struct S2nLargeSlot){
            .ptr = ptr,
            .size = size,
        };
        return S2N_SUCCESS;
    }
    free(ptr);
    return S2N_SUCCESS;
}

struct S2nCrlBind {
    struct s2n_crl *crl;
    uint64_t issuer_hash;
};

struct S2nPskCacheEntry {
    struct s2n_psk *psk;
    uint64_t hash;
    uint16_t identity_len;
    uint16_t secret_len;
    uint8_t hmac_alg;
    bool valid;
    uint8_t identity[KETTLES_MAX_PSK_ID];
    uint8_t secret[64];
};

struct TlsPskMeta {
    uint32_t serial;
    uint16_t id_len;
    uint8_t id[KETTLES_MAX_PSK_ID];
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

    /* 2-way set-associative hashed s2n_psk cache avoiding per-handshake alloc/free */
    struct S2nPskCacheEntry psk_cache[S2N_PSK_CACHE_SETS][S2N_PSK_CACHE_WAYS];
    uint8_t psk_cache_lru[S2N_PSK_CACHE_SETS];

    char *client_truststore;
    bool require_alpn_sunrpc;
    bool allow_client_anon;
};

struct TlsBackendConn {
    /* Cache line 0: hot I/O & step state */
    struct s2n_connection *conn;
    struct TlsBuffer *cur_rx;
    struct TlsBuffer *cur_tx;
    struct TlsBackendCtx *ctx;
    enum TlsRole role;
    enum HandshakeAuthMode auth_mode;
    uint16_t num_psks;
    uint16_t expected_peername_len;
    uint16_t expected_peername_suffix_len;
    uint16_t extra_psks_cap;
    int peername_ip_family;
    bool has_peername;
    const char *expected_peername_dot;

    /* Cold / secondary fields */
    struct s2n_config *ephemeral_cfg;
    struct s2n_cert_chain_and_key *ephemeral_cert;
    struct TlsPskMeta *extra_psks;
    uint8_t peername_ip[16];
    struct Tls13AppSecrets secrets;
    char expected_peername[256];
    struct TlsPskMeta inline_psk;
};

static int s2n_io_recv_cb(void *io_ctx, uint8_t *buf, uint32_t len)
{
    struct TlsBackendConn *c = io_ctx;
    struct TlsBuffer *rx = (c != nullptr) ? c->cur_rx : nullptr;
    if (rx == nullptr) {
        errno = EAGAIN;
        return -1;
    }
    size_t avail = rx->len - rx->pos;
    if (avail == 0) {
        errno = EAGAIN;
        return -1;
    }
    size_t take = avail < (size_t)len ? avail : (size_t)len;
    memcpy(buf, rx->data + rx->pos, take);
    rx->pos += take;
    return (int)take;
}

static int s2n_io_send_cb(void *io_ctx, const uint8_t *buf, uint32_t len)
{
    struct TlsBackendConn *c = io_ctx;
    struct TlsBuffer *tx = (c != nullptr) ? c->cur_tx : nullptr;
    if (tx == nullptr) {
        errno = EAGAIN;
        return -1;
    }
    size_t space = tx->cap - tx->len;
    if (space == 0) {
        errno = EAGAIN;
        return -1;
    }
    size_t take = space < (size_t)len ? space : (size_t)len;
    memcpy(tx->data + tx->len, buf, take);
    tx->len += take;
    return (int)take;
}

static int s2n_keylog_capture_cb(void *ctx, struct s2n_connection *conn, uint8_t *logline,
                                 size_t len)
{
    (void)ctx;
    if (logline != nullptr && len > 89U && logline[7] == 'T') {
        struct TlsBackendConn *c = s2n_connection_get_ctx(conn);
        if (c != nullptr && !(c->secrets.has_client_secret && c->secrets.has_server_secret)) {
            kdf_parse_nss_keylog_line((const char *)logline, len, &c->secrets);
        }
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

static int parse_ip_literal(const char *s, uint8_t out[restrict static 16])
{
    if (s == nullptr || s[0] == '\0') {
        return 0;
    }
    unsigned char c0 = (unsigned char)s[0];
    bool starts_digit = (c0 >= '0' && c0 <= '9');
    bool starts_hex_or_colon =
        starts_digit || c0 == ':' || (c0 >= 'a' && c0 <= 'f') || (c0 >= 'A' && c0 <= 'F');
    if (!starts_hex_or_colon) {
        return 0;
    }
    if (starts_digit && strchr(s, '.') != nullptr) {
        struct in_addr a4 = {};
        if (inet_pton(AF_INET, s, &a4) == 1) {
            memcpy(out, &a4, sizeof(a4));
            return AF_INET;
        }
    }
    if (strchr(s, ':') != nullptr) {
        struct in6_addr a6 = {};
        if (inet_pton(AF_INET6, s, &a6) == 1) {
            memcpy(out, &a6, sizeof(a6));
            return AF_INET6;
        }
    }
    return 0;
}

static uint8_t s2n_client_verify_host(const char *host_name, size_t host_name_len, void *data)
{
    const struct TlsBackendConn *c = data;
    if (c == nullptr || !c->has_peername) {
        return 1;
    }
    if (host_name_len == c->expected_peername_len &&
        strncasecmp(host_name, c->expected_peername, host_name_len) == 0) {
        return 1;
    }
    if (c->peername_ip_family != 0) {
        if (host_name_len > 0U && host_name_len < 64U) {
            char tmp[64];
            memcpy(tmp, host_name, host_name_len);
            tmp[host_name_len] = '\0';
            uint8_t cand[16] = {};
            if (parse_ip_literal(tmp, cand) == c->peername_ip_family) {
                size_t cmp_len = (c->peername_ip_family == AF_INET) ? 4U : 16U;
                if (memcmp(cand, c->peername_ip, cmp_len) == 0) {
                    return 1;
                }
            }
        }
        return 0;
    }
    /* RFC 6125 single-label wildcard (*.example.com) */
    if (host_name_len > 2U && host_name[0] == '*' && host_name[1] == '.' &&
        c->expected_peername_dot != nullptr) {
        if (c->expected_peername_suffix_len == host_name_len - 1U &&
            strncasecmp(c->expected_peername_dot, host_name + 1, c->expected_peername_suffix_len) ==
                0) {
            return 1;
        }
    }
    return 0;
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

[[nodiscard]] static int set_fast_tls13_policy(struct s2n_config *cfg)
{
    /* Strictly TLS 1.3-only, X25519-first, PQ-free policy (no ML-KEM dual keyshares). */
    if (s2n_config_set_cipher_preferences(cfg, "20240503") == S2N_SUCCESS) {
        return 0;
    }
    if (s2n_config_set_cipher_preferences(cfg, "20230317") == S2N_SUCCESS) {
        return 0;
    }
    if (s2n_config_set_cipher_preferences(cfg, "default_tls13") == S2N_SUCCESS) {
        return 0;
    }
    return -EINVAL;
}

[[nodiscard]] static int configure_s2n_base(struct s2n_config *cfg, const char *truststore,
                                            struct S2nCrlBind *crl_bind, bool set_alpn,
                                            bool load_system_if_null)
{
    if (set_fast_tls13_policy(cfg) != 0) {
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
    } else if (load_system_if_null) {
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

[[nodiscard]] static int s2n_ensure_client_anon_cfg(struct TlsBackendCtx *ctx)
{
    if (ctx->client_anon_cfg != nullptr) {
        return 0;
    }
    if (!ctx->allow_client_anon) {
        return -ENOKEY;
    }
    struct s2n_config *cfg = s2n_config_new_minimal();
    if (cfg == nullptr) {
        return -ENOMEM;
    }
    int rc = configure_s2n_base(cfg, ctx->client_truststore, &ctx->client_crl_bind,
                                ctx->require_alpn_sunrpc, true);
    if (rc != 0) {
        (void)s2n_config_free(cfg);
        return rc;
    }
    ctx->client_anon_cfg = cfg;
    return 0;
}

[[nodiscard]] static int s2n_ensure_psk_cfg(struct TlsBackendCtx *ctx, enum TlsRole role)
{
    struct s2n_config **slot =
        (role == TLS_ROLE_SERVER) ? &ctx->server_psk_cfg : &ctx->client_psk_cfg;
    if (*slot != nullptr) {
        return 0;
    }
    struct s2n_config *cfg = s2n_config_new_minimal();
    if (cfg == nullptr) {
        return -ENOMEM;
    }
    if (set_fast_tls13_policy(cfg) != 0 ||
        s2n_config_set_session_tickets_onoff(cfg, 0) != S2N_SUCCESS ||
        s2n_config_set_initial_ticket_count(cfg, 0) != S2N_SUCCESS ||
        s2n_config_set_key_log_cb(cfg, s2n_keylog_capture_cb, nullptr) != S2N_SUCCESS ||
        s2n_config_set_psk_mode(cfg, S2N_PSK_MODE_EXTERNAL) != S2N_SUCCESS) {
        (void)s2n_config_free(cfg);
        return -EINVAL;
    }
    if (ctx->require_alpn_sunrpc) {
        static const char *const alpn_list[1] = {KETTLES_ALPN_SUNRPC};
        if (s2n_config_set_protocol_preferences(cfg, alpn_list, 1) != S2N_SUCCESS) {
            (void)s2n_config_free(cfg);
            return -EINVAL;
        }
    }
    *slot = cfg;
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
        struct TlsBackendConn *pc = ctx->client_pool[i];
        if (pc->conn != nullptr) {
            (void)s2n_connection_free(pc->conn);
        }
        if (pc->extra_psks != nullptr) {
            free_sized(pc->extra_psks, (size_t)pc->extra_psks_cap * sizeof(*pc->extra_psks));
        }
        free_sized(pc, sizeof(*pc));
    }
    for (size_t i = 0; i < ctx->server_pool_len; ++i) {
        struct TlsBackendConn *pc = ctx->server_pool[i];
        if (pc->conn != nullptr) {
            (void)s2n_connection_free(pc->conn);
        }
        if (pc->extra_psks != nullptr) {
            free_sized(pc->extra_psks, (size_t)pc->extra_psks_cap * sizeof(*pc->extra_psks));
        }
        free_sized(pc, sizeof(*pc));
    }
    for (size_t s = 0; s < S2N_PSK_CACHE_SETS; ++s) {
        for (size_t w = 0; w < S2N_PSK_CACHE_WAYS; ++w) {
            struct S2nPskCacheEntry *ce = &ctx->psk_cache[s][w];
            if (ce->psk != nullptr) {
                (void)s2n_psk_free(&ce->psk);
            }
            memset_explicit(ce->secret, 0, sizeof(ce->secret));
        }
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
    if (s2n_active_ctx_count > 0U) {
        s2n_active_ctx_count--;
        if (s2n_active_ctx_count == 0U) {
            s2n_slab_drain();
        }
    }
}

static int s2n_ctx_create(const struct TlsBackendConfig cfg[restrict static 1],
                          struct TlsBackendCtx **out_ctx)
{
    *out_ctx = nullptr;
    if (!s2n_initialized) {
        (void)setenv("S2N_DONT_MLOCK", "1", 1);
        (void)s2n_mem_set_callbacks(s2n_mem_init_cb, s2n_mem_cleanup_cb, s2n_mem_malloc_cb,
                                    s2n_mem_free_cb);
        if (s2n_init() != S2N_SUCCESS) {
            s2n_slab_drain();
            return -EIO;
        }
        s2n_initialized = true;
    }

    struct TlsBackendCtx *ctx = calloc(1, sizeof(*ctx));
    if (ctx == nullptr) {
        if (s2n_active_ctx_count == 0U) {
            s2n_slab_drain();
        }
        return -ENOMEM;
    }
    s2n_active_ctx_count++;

    ctx->require_alpn_sunrpc = cfg->require_alpn_sunrpc;
    bool has_client_truststore =
        (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0');
    if (has_client_truststore) {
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

    bool has_client_cert = (cfg->client_cert != nullptr && cfg->client_privkey != nullptr &&
                            cfg->client_cert[0] != '\0' && cfg->client_privkey[0] != '\0');
    bool has_client_cfg =
        has_client_truststore || (cfg->client_cert != nullptr && cfg->client_cert[0] != '\0');
    bool has_server_cfg = (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
                           cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0');

    ctx->allow_client_anon = has_client_cfg || !has_server_cfg;

    /* 1. Client mTLS config (xprtsec=mtls) when default client cert+key provided */
    if (has_client_cert) {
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
                                cfg->require_alpn_sunrpc, true);
        if (rc != 0 ||
            s2n_config_add_cert_chain_and_key_to_store(ctx->client_mtls_cfg,
                                                       ctx->client_default_cert) != S2N_SUCCESS ||
            s2n_config_set_client_auth_type(ctx->client_mtls_cfg, S2N_CERT_AUTH_OPTIONAL) !=
                S2N_SUCCESS) {
            s2n_ctx_destroy(ctx);
            return rc != 0 ? rc : -EINVAL;
        }
    }

    /* 2. Client X.509 server-auth config: validate explicit truststore eagerly if mTLS didn't;
     * defer system-CA loading until first HS_AUTH_UNAUTH connection so PSK/mTLS avoid ~3.6 MiB. */
    if (has_client_truststore && ctx->client_mtls_cfg == nullptr) {
        rc = s2n_ensure_client_anon_cfg(ctx);
        if (rc != 0) {
            s2n_ctx_destroy(ctx);
            return rc;
        }
    }

    /* 3. Server config (supports BOTH xprtsec=tls and xprtsec=mtls via S2N_CERT_AUTH_OPTIONAL) */
    if (has_server_cfg) {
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
                                cfg->require_alpn_sunrpc, false);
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

    /* 4. External PSK client/server configs are materialized lazily on first HS_AUTH_PSK use. */
    *out_ctx = ctx;
    return 0;
}

static inline uint64_t psk_hash_entry(const struct TlsPskEntry *e)
{
    uint64_t h = 0xcbf29ce484222325ULL;
    h ^=
        ((uint64_t)e->hmac_alg << 32) | ((uint64_t)e->identity_len << 16) | (uint64_t)e->secret_len;
    h *= 0x100000001b3ULL;
    size_t i = 0;
    for (; i + 8U <= e->identity_len; i += 8U) {
        uint64_t v = 0;
        memcpy(&v, e->identity + i, sizeof(v));
        h ^= v;
        h *= 0x100000001b3ULL;
    }
    for (; i < e->identity_len; ++i) {
        h ^= e->identity[i];
        h *= 0x100000001b3ULL;
    }
    i = 0;
    for (; i + 8U <= e->secret_len; i += 8U) {
        uint64_t v = 0;
        memcpy(&v, e->secret + i, sizeof(v));
        h ^= v;
        h *= 0x100000001b3ULL;
    }
    for (; i < e->secret_len; ++i) {
        h ^= e->secret[i];
        h *= 0x100000001b3ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

static inline bool psk_cache_entry_matches(const struct S2nPskCacheEntry *ce, uint64_t hash,
                                           const struct TlsPskEntry *e)
{
    return ce->valid && ce->hash == hash && ce->hmac_alg == (uint8_t)e->hmac_alg &&
           ce->identity_len == e->identity_len && ce->secret_len == e->secret_len &&
           memcmp(ce->identity, e->identity, e->identity_len) == 0 &&
           memcmp(ce->secret, e->secret, e->secret_len) == 0;
}

[[nodiscard]] static struct s2n_psk *s2n_get_or_cache_psk(struct TlsBackendCtx *ctx,
                                                          const struct TlsPskEntry *e)
{
    bool cacheable = e->secret_len <= sizeof(ctx->psk_cache[0][0].secret) &&
                     e->identity_len <= sizeof(ctx->psk_cache[0][0].identity);
    uint64_t h = 0;
    size_t set = 0;
    if (cacheable) {
        h = psk_hash_entry(e);
        set = (size_t)(h & (S2N_PSK_CACHE_SETS - 1U));
        for (size_t w = 0; w < S2N_PSK_CACHE_WAYS; ++w) {
            if (psk_cache_entry_matches(&ctx->psk_cache[set][w], h, e)) {
                ctx->psk_cache_lru[set] = (uint8_t)(w ^ 1U);
                return ctx->psk_cache[set][w].psk;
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

    if (cacheable) {
        size_t way = (size_t)(ctx->psk_cache_lru[set] & 1U);
        ctx->psk_cache_lru[set] = (uint8_t)(way ^ 1U);
        struct S2nPskCacheEntry *ce = &ctx->psk_cache[set][way];
        if (ce->psk != nullptr) {
            (void)s2n_psk_free(&ce->psk);
            memset_explicit(ce->secret, 0, sizeof(ce->secret));
        }
        ce->psk = psk;
        ce->hash = h;
        memcpy(ce->identity, e->identity, e->identity_len);
        memcpy(ce->secret, e->secret, e->secret_len);
        ce->identity_len = e->identity_len;
        ce->secret_len = (uint16_t)e->secret_len;
        ce->hmac_alg = (uint8_t)e->hmac_alg;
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
    c->expected_peername_len = 0;
    c->expected_peername_dot = nullptr;
    c->expected_peername_suffix_len = 0;
    c->peername_ip_family = 0;
    c->num_psks = 0;
    c->inline_psk.serial = 0;
    c->inline_psk.id_len = 0;

    bool had_ephemeral = (c->ephemeral_cfg != nullptr || c->ephemeral_cert != nullptr);
    bool can_pool = !had_ephemeral && c->ctx != nullptr &&
                    ((c->role == TLS_ROLE_SERVER && c->ctx->server_pool_len < S2N_POOL_CAP) ||
                     (c->role == TLS_ROLE_CLIENT && c->ctx->client_pool_len < S2N_POOL_CAP));
    bool pooled = false;
    if (c->conn != nullptr) {
        if (can_pool && s2n_connection_wipe(c->conn) == S2N_SUCCESS) {
            (void)s2n_connection_release_buffers(c->conn);
            if (c->role == TLS_ROLE_SERVER) {
                c->ctx->server_pool[c->ctx->server_pool_len++] = c;
            } else {
                c->ctx->client_pool[c->ctx->client_pool_len++] = c;
            }
            pooled = true;
        } else {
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
        if (c->extra_psks != nullptr) {
            free_sized(c->extra_psks, (size_t)c->extra_psks_cap * sizeof(*c->extra_psks));
            c->extra_psks = nullptr;
            c->extra_psks_cap = 0;
        }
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
    bool use_ephemeral_override = false;

    /* Validate params and resolve config before touching connection pools. */
    if (params->auth_mode == HS_AUTH_PSK) {
        if (params->num_psks == 0 || params->psks == nullptr) {
            err = -ENOKEY;
            goto fail;
        }
        int prc = s2n_ensure_psk_cfg(ctx, params->role);
        if (prc != 0) {
            err = prc;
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
            use_ephemeral_override = true;
        } else if (params->auth_mode == HS_AUTH_X509) {
            if (ctx->client_mtls_cfg == nullptr) {
                err = -ENOKEY;
                goto fail;
            }
            use_cfg = ctx->client_mtls_cfg;
        } else {
            int arc = s2n_ensure_client_anon_cfg(ctx);
            if (arc != 0) {
                err = arc;
                goto fail;
            }
            use_cfg = ctx->client_anon_cfg;
        }
    }

    if (!use_ephemeral_override && params->role == TLS_ROLE_SERVER && ctx->server_pool_len > 0) {
        c = ctx->server_pool[--ctx->server_pool_len];
    } else if (!use_ephemeral_override && params->role == TLS_ROLE_CLIENT &&
               ctx->client_pool_len > 0) {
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
    c->expected_peername_len = 0;
    c->expected_peername_dot = nullptr;
    c->expected_peername_suffix_len = 0;
    c->peername_ip_family = 0;
    c->num_psks = 0;

    if (use_ephemeral_override) {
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
            configure_s2n_base(c->ephemeral_cfg, ctx->client_truststore, &ctx->client_crl_bind,
                               ctx->require_alpn_sunrpc, true) != 0 ||
            s2n_config_add_cert_chain_and_key_to_store(c->ephemeral_cfg, c->ephemeral_cert) !=
                S2N_SUCCESS ||
            s2n_config_set_client_auth_type(c->ephemeral_cfg, S2N_CERT_AUTH_OPTIONAL) !=
                S2N_SUCCESS ||
            s2n_config_set_verify_host_callback(c->ephemeral_cfg, s2n_client_verify_host,
                                                nullptr) != S2N_SUCCESS) {
            err = -ENOKEY;
            goto fail;
        }
        use_cfg = c->ephemeral_cfg;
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

    if (s2n_connection_set_ctx(c->conn, c) != S2N_SUCCESS) {
        err = -EINVAL;
        goto fail;
    }

    if (s2n_connection_set_recv_cb(c->conn, s2n_io_recv_cb) != S2N_SUCCESS ||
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
        c->expected_peername_len = (uint16_t)plen;
        c->has_peername = true;
        c->peername_ip_family = parse_ip_literal(c->expected_peername, c->peername_ip);

        if (c->peername_ip_family == 0) {
            const char *dot = memchr(c->expected_peername, '.', plen);
            if (dot != nullptr && dot > c->expected_peername) {
                c->expected_peername_dot = dot;
                c->expected_peername_suffix_len =
                    (uint16_t)(plen - (size_t)(dot - c->expected_peername));
            }
            /* RFC 6066 prohibits literal IPs in SNI extension; still verify against cert CN/SAN. */
            (void)s2n_set_server_name(c->conn, c->expected_peername);
        }
        if (params->auth_mode != HS_AUTH_PSK) {
            (void)s2n_connection_set_verify_host_callback(c->conn, s2n_client_verify_host, c);
        }
    }

    if (params->auth_mode == HS_AUTH_PSK) {
        size_t count = params->num_psks < KETTLES_MAX_PSKS ? params->num_psks : KETTLES_MAX_PSKS;
        if (count > 1U) {
            size_t need = count - 1U;
            if (need > (size_t)c->extra_psks_cap) {
                struct TlsPskMeta *grown = malloc(need * sizeof(*grown));
                if (grown == nullptr) {
                    err = -ENOMEM;
                    goto fail;
                }
                if (c->extra_psks != nullptr) {
                    free_sized(c->extra_psks, (size_t)c->extra_psks_cap * sizeof(*c->extra_psks));
                }
                c->extra_psks = grown;
                c->extra_psks_cap = (uint16_t)need;
            }
        }
        for (size_t i = 0; i < count; ++i) {
            const struct TlsPskEntry *e = &params->psks[i];
            bool cacheable = e->secret_len <= sizeof(ctx->psk_cache[0][0].secret) &&
                             e->identity_len <= sizeof(ctx->psk_cache[0][0].identity);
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

            struct TlsPskMeta *dst = (i == 0U) ? &c->inline_psk : &c->extra_psks[i - 1U];
            dst->serial = e->key_serial;
            dst->id_len = e->identity_len;
            memcpy(dst->id, e->identity, e->identity_len);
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

    c->cur_rx = rx;
    c->cur_tx = tx;
    s2n_blocked_status blocked = S2N_NOT_BLOCKED;
    int rc = s2n_negotiate(c->conn, &blocked);
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;

    if (rc != S2N_SUCCESS) {
        int etype = s2n_error_get_type(s2n_errno);
        if (etype == S2N_ERR_T_BLOCKED) {
            res->positive_errno = 0;
            res->error_detail = nullptr;
            if (blocked == S2N_BLOCKED_ON_READ) {
                (void)s2n_connection_release_buffers(c->conn);
                TracyCZoneEnd(zone);
                return TLS_STEP_WANT_READ;
            }
            TracyCZoneEnd(zone);
            return TLS_STEP_WANT_WRITE;
        }
        *res = (struct TlsHandshakeResult){};
        res->error_detail = s2n_strerror(s2n_errno, "EN");
        res->positive_errno = (etype == S2N_ERR_T_IO) ? EIO : EACCES;
        (void)s2n_connection_release_buffers(c->conn);
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    *res = (struct TlsHandshakeResult){};

    /* Enforce RFC 9289 TLS 1.3 strictly */
    if (s2n_connection_get_actual_protocol_version(c->conn) != S2N_TLS13) {
        res->error_detail = "TLS 1.3 required";
        res->positive_errno = EACCES;
        kdf_wipe_secrets(&c->secrets);
        (void)s2n_connection_release_buffers(c->conn);
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (c->ctx->require_alpn_sunrpc) {
        const char *alpn = s2n_get_application_protocol(c->conn);
        if (alpn == nullptr || strcmp(alpn, KETTLES_ALPN_SUNRPC) != 0) {
            res->error_detail = "ALPN sunrpc required";
            res->positive_errno = EACCES;
            kdf_wipe_secrets(&c->secrets);
            (void)s2n_connection_release_buffers(c->conn);
            TracyCZoneEnd(zone);
            return TLS_STEP_ERROR;
        }
    }

    uint8_t iana0 = 0;
    uint8_t iana1 = 0;
    if (s2n_connection_get_cipher_iana_value(c->conn, &iana0, &iana1) != S2N_SUCCESS) {
        res->error_detail = "no negotiated cipher";
        res->positive_errno = EIO;
        kdf_wipe_secrets(&c->secrets);
        (void)s2n_connection_release_buffers(c->conn);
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
        kdf_wipe_secrets(&c->secrets);
        (void)s2n_connection_release_buffers(c->conn);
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
        kdf_wipe_secrets(&c->secrets);
        (void)s2n_connection_release_buffers(c->conn);
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    /* Check peer authentication (mTLS client cert or PSK identity) */
    if (c->auth_mode == HS_AUTH_PSK) {
        uint16_t id_len = 0;
        if (s2n_connection_get_negotiated_psk_identity_length(c->conn, &id_len) == S2N_SUCCESS &&
            id_len > 0 && id_len <= KETTLES_MAX_PSK_ID) {
            uint8_t id_buf[KETTLES_MAX_PSK_ID];
            if (s2n_connection_get_negotiated_psk_identity(c->conn, id_buf, id_len) ==
                S2N_SUCCESS) {
                if (c->num_psks > 0U && c->inline_psk.id_len == id_len &&
                    memcmp(c->inline_psk.id, id_buf, id_len) == 0) {
                    res->peer_authenticated = true;
                    res->matched_psk_serial = c->inline_psk.serial;
                } else {
                    for (size_t i = 1; i < (size_t)c->num_psks; ++i) {
                        const struct TlsPskMeta *pm = &c->extra_psks[i - 1U];
                        if (pm->id_len == id_len && memcmp(pm->id, id_buf, id_len) == 0) {
                            res->peer_authenticated = true;
                            res->matched_psk_serial = pm->serial;
                            break;
                        }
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
    (void)s2n_connection_release_buffers(c->conn);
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

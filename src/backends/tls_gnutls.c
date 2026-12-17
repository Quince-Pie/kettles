#include "profile.h"
#include "tls_backend.h"

#include <arpa/inet.h>
#include <errno.h>
#include <gnutls/gnutls.h>
#include <gnutls/x509.h>
#include <stdlib.h>
#include <string.h>

static bool is_ip_literal(const char *s)
{
    struct in_addr a4 = {};
    struct in6_addr a6 = {};
    return inet_pton(AF_INET, s, &a4) == 1 || inet_pton(AF_INET6, s, &a6) == 1;
}

struct TlsBackendCtx {
    gnutls_certificate_credentials_t client_anon_cred;
    gnutls_certificate_credentials_t client_mtls_cred;
    gnutls_certificate_credentials_t server_cred;
    gnutls_priority_t x509_prio;
    gnutls_priority_t psk_prio;
    char *client_truststore;
    char *client_crl;
    bool require_alpn_sunrpc;
};

struct TlsBackendConn {
    struct TlsBackendCtx *ctx;
    gnutls_session_t session;
    gnutls_certificate_credentials_t ephemeral_x509_cred;
    gnutls_psk_client_credentials_t psk_client_cred;
    gnutls_psk_server_credentials_t psk_server_cred;

    struct TlsBuffer *cur_rx;
    struct TlsBuffer *cur_tx;

    enum TlsRole role;
    enum HandshakeAuthMode auth_mode;
    char peername[256];
    struct TlsPskEntry psks[KETTLES_MAX_PSKS];
    size_t num_psks;
    uint32_t matched_psk_serial;
};

static ssize_t gnutls_io_pull(gnutls_transport_ptr_t ptr, void *data, size_t len)
{
    struct TlsBackendConn *c = ptr;
    if (c == nullptr || c->cur_rx == nullptr) {
        if (c != nullptr) {
            gnutls_transport_set_errno(c->session, EAGAIN);
        }
        return -1;
    }
    size_t avail = c->cur_rx->len - c->cur_rx->pos;
    if (avail == 0) {
        gnutls_transport_set_errno(c->session, EAGAIN);
        return -1;
    }
    size_t take = avail < len ? avail : len;
    memcpy(data, c->cur_rx->data + c->cur_rx->pos, take);
    c->cur_rx->pos += take;
    return (ssize_t)take;
}

static ssize_t gnutls_io_push(gnutls_transport_ptr_t ptr, const void *data, size_t len)
{
    struct TlsBackendConn *c = ptr;
    if (c == nullptr || c->cur_tx == nullptr) {
        if (c != nullptr) {
            gnutls_transport_set_errno(c->session, EAGAIN);
        }
        return -1;
    }
    size_t space = c->cur_tx->cap - c->cur_tx->len;
    if (space == 0) {
        gnutls_transport_set_errno(c->session, EAGAIN);
        return -1;
    }
    size_t take = space < len ? space : len;
    memcpy(c->cur_tx->data + c->cur_tx->len, data, take);
    c->cur_tx->len += take;
    return (ssize_t)take;
}

static int gnutls_psk_server_cb(gnutls_session_t session, const gnutls_datum_t *username,
                                gnutls_datum_t *key)
{
    struct TlsBackendConn *c = gnutls_session_get_ptr(session);
    if (c == nullptr || username == nullptr || key == nullptr) {
        return -1;
    }
    for (size_t i = 0; i < c->num_psks; ++i) {
        const struct TlsPskEntry *e = &c->psks[i];
        if (e->identity_len == username->size &&
            memcmp(e->identity, username->data, e->identity_len) == 0) {
            unsigned char *k = gnutls_malloc(e->secret_len);
            if (k == nullptr) {
                return -1;
            }
            memcpy(k, e->secret, e->secret_len);
            key->data = k;
            key->size = e->secret_len;
            c->matched_psk_serial = e->key_serial;
            return 0;
        }
    }
    return -1;
}

static void gnutls_ctx_destroy(struct TlsBackendCtx *ctx)
{
    if (ctx == nullptr) {
        return;
    }
    if (ctx->client_anon_cred != nullptr) {
        gnutls_certificate_free_credentials(ctx->client_anon_cred);
    }
    if (ctx->client_mtls_cred != nullptr) {
        gnutls_certificate_free_credentials(ctx->client_mtls_cred);
    }
    if (ctx->server_cred != nullptr) {
        gnutls_certificate_free_credentials(ctx->server_cred);
    }
    if (ctx->x509_prio != nullptr) {
        gnutls_priority_deinit(ctx->x509_prio);
    }
    if (ctx->psk_prio != nullptr) {
        gnutls_priority_deinit(ctx->psk_prio);
    }
    free(ctx->client_truststore);
    free(ctx->client_crl);
    free_sized(ctx, sizeof(*ctx));
}

[[nodiscard]] static int load_trust_and_crl(gnutls_certificate_credentials_t cred,
                                            const char *truststore, const char *crl)
{
    if (truststore != nullptr && truststore[0] != '\0') {
        if (gnutls_certificate_set_x509_trust_file(cred, truststore, GNUTLS_X509_FMT_PEM) < 0) {
            return -ENOENT;
        }
    } else {
        if (gnutls_certificate_set_x509_system_trust(cred) < 0) {
            return -ENOENT;
        }
    }
    if (crl != nullptr && crl[0] != '\0') {
        if (gnutls_certificate_set_x509_crl_file(cred, crl, GNUTLS_X509_FMT_PEM) < 0) {
            return -ENOENT;
        }
    }
    return 0;
}

static int gnutls_ctx_create(const struct TlsBackendConfig cfg[restrict static 1],
                             struct TlsBackendCtx **out_ctx)
{
    *out_ctx = nullptr;
    struct TlsBackendCtx *ctx = calloc(1, sizeof(*ctx));
    if (ctx == nullptr) {
        return -ENOMEM;
    }
    ctx->require_alpn_sunrpc = cfg->require_alpn_sunrpc;
    if (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0') {
        ctx->client_truststore = strdup(cfg->client_truststore);
        if (ctx->client_truststore == nullptr) {
            gnutls_ctx_destroy(ctx);
            return -ENOMEM;
        }
    }
    if (cfg->client_crl != nullptr && cfg->client_crl[0] != '\0') {
        ctx->client_crl = strdup(cfg->client_crl);
        if (ctx->client_crl == nullptr) {
            gnutls_ctx_destroy(ctx);
            return -ENOMEM;
        }
    }

    if (gnutls_priority_init2(&ctx->x509_prio, "NORMAL:-VERS-ALL:+VERS-TLS1.3", nullptr, 0) < 0 ||
        gnutls_priority_init2(&ctx->psk_prio,
                              "NORMAL:-VERS-ALL:+VERS-TLS1.3:+ECDHE-PSK:+DHE-PSK:+PSK", nullptr,
                              0) < 0) {
        gnutls_ctx_destroy(ctx);
        return -EINVAL;
    }

    bool has_client_cfg =
        (cfg->client_truststore != nullptr && cfg->client_truststore[0] != '\0') ||
        (cfg->client_cert != nullptr && cfg->client_cert[0] != '\0');
    bool has_server_cfg = (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
                           cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0');

    if (has_client_cfg || !has_server_cfg) {
        if (gnutls_certificate_allocate_credentials(&ctx->client_anon_cred) < 0 ||
            load_trust_and_crl(ctx->client_anon_cred, cfg->client_truststore, cfg->client_crl) !=
                0) {
            gnutls_ctx_destroy(ctx);
            return -ENOENT;
        }
    }

    if (cfg->client_cert != nullptr && cfg->client_privkey != nullptr &&
        cfg->client_cert[0] != '\0' && cfg->client_privkey[0] != '\0') {
        if (gnutls_certificate_allocate_credentials(&ctx->client_mtls_cred) < 0 ||
            load_trust_and_crl(ctx->client_mtls_cred, cfg->client_truststore, cfg->client_crl) !=
                0 ||
            gnutls_certificate_set_x509_key_file(ctx->client_mtls_cred, cfg->client_cert,
                                                 cfg->client_privkey, GNUTLS_X509_FMT_PEM) < 0) {
            gnutls_ctx_destroy(ctx);
            return -ENOENT;
        }
    }

    if (cfg->server_cert != nullptr && cfg->server_privkey != nullptr &&
        cfg->server_cert[0] != '\0' && cfg->server_privkey[0] != '\0') {
        if (gnutls_certificate_allocate_credentials(&ctx->server_cred) < 0 ||
            load_trust_and_crl(ctx->server_cred, cfg->server_truststore, cfg->server_crl) != 0 ||
            gnutls_certificate_set_x509_key_file(ctx->server_cred, cfg->server_cert,
                                                 cfg->server_privkey, GNUTLS_X509_FMT_PEM) < 0) {
            gnutls_ctx_destroy(ctx);
            return -ENOENT;
        }
    }

    *out_ctx = ctx;
    return 0;
}

static void gnutls_conn_destroy(struct TlsBackendConn *c)
{
    if (c == nullptr) {
        return;
    }
    memset_explicit(c->psks, 0, sizeof(c->psks));
    if (c->session != nullptr) {
        gnutls_deinit(c->session);
    }
    if (c->ephemeral_x509_cred != nullptr) {
        gnutls_certificate_free_credentials(c->ephemeral_x509_cred);
    }
    if (c->psk_client_cred != nullptr) {
        gnutls_psk_free_client_credentials(c->psk_client_cred);
    }
    if (c->psk_server_cred != nullptr) {
        gnutls_psk_free_server_credentials(c->psk_server_cred);
    }
    free_sized(c, sizeof(*c));
}

static int gnutls_conn_create(struct TlsBackendCtx *ctx,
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

    /* GNUTLS_NO_TICKETS disables TLS 1.3 NewSessionTicket emission on server side!
     * GNUTLS_FORCE_CLIENT_CERT ensures mTLS clients always present their certificate
     * rather than silently downgrading to anonymous TLS when server CA list differs. */
    unsigned int flags = (params->role == TLS_ROLE_SERVER ? GNUTLS_SERVER : GNUTLS_CLIENT) |
                         GNUTLS_NONBLOCK | GNUTLS_NO_TICKETS;
    if (params->role == TLS_ROLE_CLIENT && params->auth_mode == HS_AUTH_X509) {
        flags |= GNUTLS_FORCE_CLIENT_CERT;
    }
    if (gnutls_init(&c->session, flags) < 0) {
        gnutls_conn_destroy(c);
        return -ENOMEM;
    }

    gnutls_session_set_ptr(c->session, c);
    gnutls_transport_set_ptr(c->session, c);
    gnutls_transport_set_pull_function(c->session, gnutls_io_pull);
    gnutls_transport_set_push_function(c->session, gnutls_io_push);

    if (ctx->require_alpn_sunrpc) {
        gnutls_datum_t proto = {
            .data = (unsigned char *)(uintptr_t)KETTLES_ALPN_SUNRPC,
            .size = (unsigned int)(sizeof(KETTLES_ALPN_SUNRPC) - 1U),
        };
        if (gnutls_alpn_set_protocols(c->session, &proto, 1, GNUTLS_ALPN_MANDATORY) < 0) {
            gnutls_conn_destroy(c);
            return -EINVAL;
        }
    }

    if (params->auth_mode == HS_AUTH_PSK) {
        if (params->num_psks == 0 || params->psks == nullptr) {
            gnutls_conn_destroy(c);
            return -ENOKEY;
        }
        size_t n = params->num_psks < KETTLES_MAX_PSKS ? params->num_psks : KETTLES_MAX_PSKS;
        memcpy(c->psks, params->psks, n * sizeof(struct TlsPskEntry));
        c->num_psks = n;

        if (gnutls_priority_set(c->session, ctx->psk_prio) < 0) {
            gnutls_conn_destroy(c);
            return -EINVAL;
        }

        if (params->role == TLS_ROLE_CLIENT) {
            const struct TlsPskEntry *e = &c->psks[0];
            gnutls_datum_t id = {.data = (unsigned char *)(uintptr_t)e->identity,
                                 .size = e->identity_len};
            gnutls_datum_t sec = {.data = (unsigned char *)(uintptr_t)e->secret,
                                  .size = e->secret_len};
            if (gnutls_psk_allocate_client_credentials(&c->psk_client_cred) < 0 ||
                gnutls_psk_set_client_credentials2(c->psk_client_cred, &id, &sec,
                                                   GNUTLS_PSK_KEY_RAW) < 0 ||
                gnutls_credentials_set(c->session, GNUTLS_CRD_PSK, c->psk_client_cred) < 0) {
                gnutls_conn_destroy(c);
                return -EINVAL;
            }
            c->matched_psk_serial = e->key_serial;
        } else {
            if (gnutls_psk_allocate_server_credentials(&c->psk_server_cred) < 0) {
                gnutls_conn_destroy(c);
                return -ENOMEM;
            }
            gnutls_psk_set_server_credentials_function2(c->psk_server_cred, gnutls_psk_server_cb);
            if (gnutls_credentials_set(c->session, GNUTLS_CRD_PSK, c->psk_server_cred) < 0) {
                gnutls_conn_destroy(c);
                return -EINVAL;
            }
        }
    } else {
        if (gnutls_priority_set(c->session, ctx->x509_prio) < 0) {
            gnutls_conn_destroy(c);
            return -EINVAL;
        }

        if (params->role == TLS_ROLE_SERVER) {
            if (ctx->server_cred == nullptr) {
                gnutls_conn_destroy(c);
                return -ENOKEY;
            }
            if (gnutls_credentials_set(c->session, GNUTLS_CRD_CERTIFICATE, ctx->server_cred) < 0) {
                gnutls_conn_destroy(c);
                return -EINVAL;
            }
            /* Request client cert optionally (supports both xprtsec=tls and xprtsec=mtls) */
            gnutls_certificate_server_set_request(c->session, GNUTLS_CERT_REQUEST);
        } else {
            gnutls_certificate_credentials_t use_cred = ctx->client_anon_cred;
            if (params->auth_mode == HS_AUTH_X509 && params->override_cert_pem != nullptr &&
                params->override_privkey_pem != nullptr) {
                if (gnutls_certificate_allocate_credentials(&c->ephemeral_x509_cred) < 0 ||
                    load_trust_and_crl(c->ephemeral_x509_cred, ctx->client_truststore,
                                       ctx->client_crl) != 0) {
                    gnutls_conn_destroy(c);
                    return -ENOKEY;
                }
                gnutls_datum_t cd = {.data = (unsigned char *)(uintptr_t)params->override_cert_pem,
                                     .size = (unsigned int)params->override_cert_pem_len};
                gnutls_datum_t kd = {.data =
                                         (unsigned char *)(uintptr_t)params->override_privkey_pem,
                                     .size = (unsigned int)params->override_privkey_pem_len};
                if (gnutls_certificate_set_x509_key_mem(c->ephemeral_x509_cred, &cd, &kd,
                                                        GNUTLS_X509_FMT_PEM) < 0) {
                    gnutls_conn_destroy(c);
                    return -ENOKEY;
                }
                use_cred = c->ephemeral_x509_cred;
            } else if (params->auth_mode == HS_AUTH_X509) {
                if (ctx->client_mtls_cred == nullptr) {
                    gnutls_conn_destroy(c);
                    return -ENOKEY;
                }
                use_cred = ctx->client_mtls_cred;
            } else if (use_cred == nullptr) {
                gnutls_conn_destroy(c);
                return -ENOKEY;
            }

            if (gnutls_credentials_set(c->session, GNUTLS_CRD_CERTIFICATE, use_cred) < 0) {
                gnutls_conn_destroy(c);
                return -EINVAL;
            }

            if (params->peername != nullptr && params->peername[0] != '\0') {
                size_t plen = strlen(params->peername);
                if (plen >= sizeof(c->peername)) {
                    plen = sizeof(c->peername) - 1U;
                }
                memcpy(c->peername, params->peername, plen);
                c->peername[plen] = '\0';
                if (!is_ip_literal(c->peername)) {
                    (void)gnutls_server_name_set(c->session, GNUTLS_NAME_DNS, c->peername, plen);
                }
                /* gnutls_session_set_verify_cert() stores the pointer without copying! */
                gnutls_session_set_verify_cert(c->session, c->peername, 0);
            } else {
                gnutls_session_set_verify_cert(c->session, nullptr, 0);
            }
        }
    }

    *out_conn = c;
    return 0;
}

[[nodiscard]] static enum Tls13CipherSuite
map_gnutls_cipher(gnutls_cipher_algorithm_t alg) KTLS_UNSEQUENCED
{
    switch (alg) {
    case GNUTLS_CIPHER_AES_128_GCM:
        return TLS13_CS_AES_128_GCM_SHA256;
    case GNUTLS_CIPHER_AES_256_GCM:
        return TLS13_CS_AES_256_GCM_SHA384;
    case GNUTLS_CIPHER_CHACHA20_POLY1305:
        return TLS13_CS_CHACHA20_POLY1305_SHA256;
    case GNUTLS_CIPHER_AES_128_CCM:
        return TLS13_CS_AES_128_CCM_SHA256;
    default:
        return TLS13_CS_UNKNOWN;
    }
}

[[nodiscard]] static uint64_t
load_be64_seq(const unsigned char s[restrict static 8]) KTLS_UNSEQUENCED
{
    return ((uint64_t)s[0] << 56) | ((uint64_t)s[1] << 48) | ((uint64_t)s[2] << 40) |
           ((uint64_t)s[3] << 32) | ((uint64_t)s[4] << 24) | ((uint64_t)s[5] << 16) |
           ((uint64_t)s[6] << 8) | (uint64_t)s[7];
}

static enum TlsStepStatus gnutls_conn_step(struct TlsBackendConn *c,
                                           struct TlsBuffer rx[restrict static 1],
                                           struct TlsBuffer tx[restrict static 1],
                                           struct TlsHandshakeResult res[restrict static 1])
{
    TracyCZoneN(zone, "gnutls_conn_step", true);
    *res = (struct TlsHandshakeResult){};

    c->cur_rx = rx;
    c->cur_tx = tx;
    int rc = gnutls_handshake(c->session);
    c->cur_rx = nullptr;
    c->cur_tx = nullptr;

    if (rc < 0) {
        if (rc == GNUTLS_E_AGAIN || rc == GNUTLS_E_INTERRUPTED) {
            int dir = gnutls_record_get_direction(c->session);
            TracyCZoneEnd(zone);
            return dir == 1 ? TLS_STEP_WANT_WRITE : TLS_STEP_WANT_READ;
        }
        res->error_detail = gnutls_strerror(rc);
        res->positive_errno = EACCES;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (gnutls_protocol_get_version(c->session) != GNUTLS_TLS1_3) {
        res->error_detail = "TLS 1.3 required";
        res->positive_errno = EACCES;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (c->ctx->require_alpn_sunrpc) {
        gnutls_datum_t selected_alpn = {};
        if (gnutls_alpn_get_selected_protocol(c->session, &selected_alpn) < 0 ||
            selected_alpn.data == nullptr ||
            selected_alpn.size != sizeof(KETTLES_ALPN_SUNRPC) - 1U ||
            memcmp(selected_alpn.data, KETTLES_ALPN_SUNRPC, selected_alpn.size) != 0) {
            res->error_detail = "ALPN sunrpc required";
            res->positive_errno = EACCES;
            TracyCZoneEnd(zone);
            return TLS_STEP_ERROR;
        }
    }

    /* Server-side optional client cert verification (xprtsec=tls vs xprtsec=mtls) */
    if (c->auth_mode != HS_AUTH_PSK && c->role == TLS_ROLE_SERVER) {
        unsigned int cert_list_size = 0;
        const gnutls_datum_t *cert_list = gnutls_certificate_get_peers(c->session, &cert_list_size);
        if (cert_list != nullptr && cert_list_size > 0) {
            unsigned int vstatus = 0;
            gnutls_typed_vdata_st vdata = {
                .type = GNUTLS_DT_KEY_PURPOSE_OID,
                .data = (unsigned char *)(uintptr_t)GNUTLS_KP_TLS_WWW_CLIENT,
                .size = 0,
            };
            if (gnutls_certificate_verify_peers(c->session, &vdata, 1, &vstatus) < 0 ||
                vstatus != 0) {
                res->error_detail = (vstatus & GNUTLS_CERT_PURPOSE_MISMATCH) != 0U
                                        ? "unsupported certificate purpose"
                                        : "certificate verification failed";
                res->positive_errno = EACCES;
                TracyCZoneEnd(zone);
                return TLS_STEP_ERROR;
            }
            kdf_sha256(cert_list[0].data, cert_list[0].size, res->peer_cert_sha256);
            res->has_peer_cert_hash = true;
            res->peer_authenticated = true;
        }
    } else if (c->auth_mode == HS_AUTH_PSK) {
        res->peer_authenticated = c->matched_psk_serial != 0;
        res->matched_psk_serial = c->matched_psk_serial;
    } else {
        res->peer_authenticated = true;
    }

    enum Tls13CipherSuite suite = map_gnutls_cipher(gnutls_cipher_get(c->session));
    if (suite == TLS13_CS_UNKNOWN) {
        res->error_detail = "unsupported cipher suite";
        res->positive_errno = EOPNOTSUPP;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }
    res->cipher_suite = suite;
    gnutls_group_t grp = gnutls_group_get(c->session);
    res->kex_group = grp != GNUTLS_GROUP_INVALID ? gnutls_group_get_name(grp) : nullptr;

    /* Extract ready-derived key, 12-byte IV, and exact sequence numbers directly! */
    gnutls_datum_t tx_mac = {};
    gnutls_datum_t tx_iv = {};
    gnutls_datum_t tx_key = {};
    unsigned char tx_seq[8] = {};
    gnutls_datum_t rx_mac = {};
    gnutls_datum_t rx_iv = {};
    gnutls_datum_t rx_key = {};
    unsigned char rx_seq[8] = {};

    if (gnutls_record_get_state(c->session, 0, &tx_mac, &tx_iv, &tx_key, tx_seq) < 0 ||
        gnutls_record_get_state(c->session, 1, &rx_mac, &rx_iv, &rx_key, rx_seq) < 0 ||
        tx_iv.size != TLS13_IV_LEN || rx_iv.size != TLS13_IV_LEN) {
        res->positive_errno = EIO;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    if (kdf_build_ktls_blob_from_key_iv(suite, tx_key.data, tx_key.size, tx_iv.data,
                                        load_be64_seq(tx_seq), &res->tx_blob) != 0 ||
        kdf_build_ktls_blob_from_key_iv(suite, rx_key.data, rx_key.size, rx_iv.data,
                                        load_be64_seq(rx_seq), &res->rx_blob) != 0) {
        kdf_wipe_blob(&res->tx_blob);
        kdf_wipe_blob(&res->rx_blob);
        res->positive_errno = EIO;
        TracyCZoneEnd(zone);
        return TLS_STEP_ERROR;
    }

    TracyCZoneEnd(zone);
    return TLS_STEP_COMPLETE;
}

static const struct TlsBackendOps gnutls_ops = {
    .name = "gnutls",
    .supports_external_psk = true,
    .ctx_create = gnutls_ctx_create,
    .ctx_destroy = gnutls_ctx_destroy,
    .conn_create = gnutls_conn_create,
    .conn_destroy = gnutls_conn_destroy,
    .conn_step = gnutls_conn_step,
};

const struct TlsBackendOps *kettles_tls_backend_ops(void)
{
    return &gnutls_ops;
}

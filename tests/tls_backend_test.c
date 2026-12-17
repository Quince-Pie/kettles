/*
 * Full in-memory sans-I/O TLS 1.3 backend contract test:
 *   - Verifies TLS 1.3 handshake + ALPN "sunrpc" + zero NewSessionTicket + exact
 *     key/IV/salt symmetry between client TX/RX and server RX/TX!
 *   - Tests:
 *       1. Server-auth X.509 (NFSv4 xprtsec=tls): server peer_authenticated == false!
 *       2. Mutual TLS X.509 (NFSv4 xprtsec=mtls): server peer_authenticated == true + cert SHA-256!
 *       3. Adversarial pipelined RPC data immediately after Client Finished: proves
 *          ZERO over-read past the TLS handshake boundary!
 *       4. Untrusted peer / wrong hostname rejection -> EACCES!
 *       5. TLS 1.3 External PSK (for PSK-capable backends)!
 *       6. Split-record 7-byte trickle delivery!
 */
#include "tls_backend.h"

#include "test_check.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int generate_test_pki(const char *dir)
{
    char cmd[2048] = {};
    int n = snprintf(
        cmd, sizeof(cmd),
        "set -e; "
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
        "  -keyout '%s/ca.key' -out '%s/ca.crt' -days 1 -subj '/CN=KettlesTestCA' 2>/dev/null; "
        "openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
        "  -keyout '%s/server.key' -out '%s/server.csr' -subj '/CN=localhost' 2>/dev/null; "
        "printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\\nextendedKeyUsage=serverAuth\\n' > "
        "'%s/srv.ext'; "
        "openssl x509 -req -in '%s/server.csr' -CA '%s/ca.crt' -CAkey '%s/ca.key' "
        "  -CAcreateserial -out '%s/server.crt' -days 1 -extfile '%s/srv.ext' 2>/dev/null; "
        "openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
        "  -keyout '%s/client.key' -out '%s/client.csr' -subj '/CN=nfs-client-1' 2>/dev/null; "
        "printf 'subjectAltName=DNS:nfs-client-1\\nextendedKeyUsage=clientAuth\\n' > '%s/cli.ext'; "
        "openssl x509 -req -in '%s/client.csr' -CA '%s/ca.crt' -CAkey '%s/ca.key' "
        "  -CAcreateserial -out '%s/client.crt' -days 1 -extfile '%s/cli.ext' 2>/dev/null; "
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes "
        "  -keyout '%s/bad_client.key' -out '%s/bad_client.crt' -days 1 -subj '/CN=rogue' "
        "  2>/dev/null",
        dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir, dir,
        dir, dir);
    CHECK(n > 0 && (size_t)n < sizeof(cmd));
    return system(cmd);
}

static char *read_file_all(const char *path, size_t *out_len)
{
    FILE *fp = fopen(path, "rb");
    CHECK(fp != nullptr);
    CHECK(fseek(fp, 0, SEEK_END) == 0);
    long sz = ftell(fp);
    CHECK(sz > 0 && sz < 1024L * 1024L);
    CHECK(fseek(fp, 0, SEEK_SET) == 0);
    size_t len = (size_t)sz;
    char *buf = calloc(1, len + 1U);
    CHECK(buf != nullptr);
    CHECK(fread(buf, 1, len, fp) == len);
    (void)fclose(fp);
    *out_len = len;
    return buf;
}

static bool run_mem_handshake(const struct TlsBackendOps *ops, struct TlsBackendCtx *ctx,
                              const struct TlsHandshakeParams *cp,
                              const struct TlsHandshakeParams *sp, size_t max_chunk,
                              bool append_pipelined_rpc, struct TlsHandshakeResult *c_res,
                              struct TlsHandshakeResult *s_res)
{
    struct TlsBackendConn *c = nullptr;
    struct TlsBackendConn *s = nullptr;
    /* Copy peername into an ephemeral buffer and clobber immediately after conn_create()
     * to verify every backend owns its peername lifetime (no dangling stack pointers!). */
    struct TlsHandshakeParams cp_local = *cp;
    char ephemeral_peer[256] = {};
    if (cp->peername != nullptr) {
        size_t plen = strlen(cp->peername);
        CHECK(plen < sizeof(ephemeral_peer));
        memcpy(ephemeral_peer, cp->peername, plen + 1U);
        cp_local.peername = ephemeral_peer;
    }
    int c_rc = ops->conn_create(ctx, &cp_local, &c);
    memset(ephemeral_peer, 'Z', sizeof(ephemeral_peer) - 1U);
    if (c_rc != 0 || ops->conn_create(ctx, sp, &s) != 0) {
        if (c != nullptr) {
            ops->conn_destroy(c);
        }
        if (s != nullptr) {
            ops->conn_destroy(s);
        }
        return false;
    }

    uint8_t c2s_mem[32'768] = {};
    uint8_t s2c_mem[32'768] = {};
    size_t c2s_len = 0;
    size_t c2s_pos = 0;
    size_t s2c_len = 0;
    size_t s2c_pos = 0;

    bool c_done = false;
    bool s_done = false;
    bool appended_tail = false;
    static constexpr uint8_t fake_rpc[16] = {0x17, 0x03, 0x03, 0x00, 0x0B, 0xDE, 0xAD, 0xBE,
                                             0xEF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77};

    for (int iter = 0; iter < 5000 && (!c_done || !s_done); ++iter) {
        if (!c_done) {
            size_t avail = s2c_len - s2c_pos;
            size_t feed = (max_chunk > 0 && avail > max_chunk) ? max_chunk : avail;
            struct TlsBuffer rx = {.data = s2c_mem + s2c_pos, .len = feed, .pos = 0, .cap = feed};
            struct TlsBuffer tx = {
                .data = c2s_mem, .len = c2s_len, .pos = 0, .cap = sizeof(c2s_mem)};
            enum TlsStepStatus st = ops->conn_step(c, &rx, &tx, c_res);
            s2c_pos += rx.pos;
            c2s_len = tx.len;
            if (st == TLS_STEP_ERROR) {
                ops->conn_destroy(c);
                ops->conn_destroy(s);
                return false;
            }
            if (st == TLS_STEP_COMPLETE) {
                c_done = true;
                if (append_pipelined_rpc && !appended_tail) {
                    memcpy(c2s_mem + c2s_len, fake_rpc, sizeof(fake_rpc));
                    c2s_len += sizeof(fake_rpc);
                    appended_tail = true;
                }
            }
        }
        if (!s_done) {
            size_t avail = c2s_len - c2s_pos;
            size_t feed = (max_chunk > 0 && avail > max_chunk) ? max_chunk : avail;
            struct TlsBuffer rx = {.data = c2s_mem + c2s_pos, .len = feed, .pos = 0, .cap = feed};
            struct TlsBuffer tx = {
                .data = s2c_mem, .len = s2c_len, .pos = 0, .cap = sizeof(s2c_mem)};
            enum TlsStepStatus st = ops->conn_step(s, &rx, &tx, s_res);
            c2s_pos += rx.pos;
            s2c_len = tx.len;
            if (st == TLS_STEP_ERROR) {
                ops->conn_destroy(c);
                ops->conn_destroy(s);
                return false;
            }
            if (st == TLS_STEP_COMPLETE) {
                s_done = true;
            }
        }
    }

    ops->conn_destroy(c);
    ops->conn_destroy(s);
    if (!c_done || !s_done) {
        return false;
    }

    /* Verify exact kTLS key/IV symmetry: client TX == server RX && client RX == server TX! */
    CHECK(c_res->cipher_suite == s_res->cipher_suite);
    CHECK(c_res->tx_blob.len == s_res->rx_blob.len && c_res->tx_blob.len >= 40U);
    CHECK(memcmp(&c_res->tx_blob.u, &s_res->rx_blob.u, c_res->tx_blob.len) == 0);
    CHECK(memcmp(&c_res->rx_blob.u, &s_res->tx_blob.u, c_res->rx_blob.len) == 0);

    /* Verify zero over-read past Client Finished into pipelined NFSv4 RPC bytes! */
    if (append_pipelined_rpc) {
        CHECK(c2s_len - c2s_pos == sizeof(fake_rpc));
        CHECK(memcmp(c2s_mem + c2s_pos, fake_rpc, sizeof(fake_rpc)) == 0);
    }
    /* Verify server emitted zero NewSessionTicket trailing bytes! */
    CHECK(s2c_len == s2c_pos);
    return true;
}

int main(void)
{
    char dir_tmpl[] = "/tmp/kettles_pki_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    CHECK(dir != nullptr);
    CHECK(generate_test_pki(dir) == 0);

    char ca[512];
    char scert[512];
    char skey[512];
    char ccert[512];
    char ckey[512];
    snprintf(ca, sizeof(ca), "%s/ca.crt", dir);
    snprintf(scert, sizeof(scert), "%s/server.crt", dir);
    snprintf(skey, sizeof(skey), "%s/server.key", dir);
    snprintf(ccert, sizeof(ccert), "%s/client.crt", dir);
    snprintf(ckey, sizeof(ckey), "%s/client.key", dir);

    const struct TlsBackendOps *ops = kettles_tls_backend_ops();
    struct TlsBackendConfig tcfg = {
        .client_truststore = ca,
        .client_cert = ccert,
        .client_privkey = ckey,
        .server_truststore = ca,
        .server_cert = scert,
        .server_privkey = skey,
        .require_alpn_sunrpc = true,
    };

    struct TlsBackendCtx *ctx = nullptr;
    CHECK(ops->ctx_create(&tcfg, &ctx) == 0);

    /* 1. xprtsec=tls (server auth only) + pipelined NFSv4 RPC non-overread proof */
    struct TlsHandshakeParams cp_tls = {
        .role = TLS_ROLE_CLIENT,
        .auth_mode = HS_AUTH_UNAUTH,
        .peername = "localhost",
    };
    struct TlsHandshakeParams sp_x509 = {
        .role = TLS_ROLE_SERVER,
        .auth_mode = HS_AUTH_X509,
    };
    struct TlsHandshakeResult cr = {};
    struct TlsHandshakeResult sr = {};
    CHECK(run_mem_handshake(ops, ctx, &cp_tls, &sp_x509, 0, true, &cr, &sr));
    CHECK(!sr.peer_authenticated); /* CRITICAL for NFSD xprtsec=tls vs mtls! */

    /* 2. xprtsec=mtls (mutual auth) + 7-byte trickle split-record stress test */
    struct TlsHandshakeParams cp_mtls = {
        .role = TLS_ROLE_CLIENT,
        .auth_mode = HS_AUTH_X509,
        .peername = "localhost",
    };
    CHECK(run_mem_handshake(ops, ctx, &cp_mtls, &sp_x509, 7, true, &cr, &sr));
    CHECK(sr.peer_authenticated);
    CHECK(sr.has_peer_cert_hash);
    if (strcmp(ops->name, "aws-lc") == 0 || strcmp(ops->name, "openssl") == 0) {
        CHECK(cr.kex_group != nullptr && strcmp(cr.kex_group, "X25519MLKEM768") == 0);
        CHECK(sr.kex_group != nullptr && strcmp(sr.kex_group, "X25519MLKEM768") == 0);
    } else if (strcmp(ops->name, "mbedtls") != 0) {
        CHECK(cr.kex_group != nullptr && cr.kex_group[0] != '\0');
        CHECK(sr.kex_group != nullptr && sr.kex_group[0] != '\0');
    }

    /* 2b. Pool-isolation check: repeated alternating UNAUTH / mTLS / IP-literal on same ctx */
    for (int round = 0; round < 3; ++round) {
        CHECK(run_mem_handshake(ops, ctx, &cp_tls, &sp_x509, 0, true, &cr, &sr));
        CHECK(!sr.peer_authenticated);
        CHECK(run_mem_handshake(ops, ctx, &cp_mtls, &sp_x509, 0, true, &cr, &sr));
        CHECK(sr.peer_authenticated && sr.has_peer_cert_hash);
    }

    /* 3. IP-literal peername (mount -t nfs4 -o xprtsec=tls 127.0.0.1:/export) MUST pass */
    struct TlsHandshakeParams cp_ip = {
        .role = TLS_ROLE_CLIENT,
        .auth_mode = HS_AUTH_UNAUTH,
        .peername = "127.0.0.1",
    };
    CHECK(run_mem_handshake(ops, ctx, &cp_ip, &sp_x509, 0, true, &cr, &sr));
    CHECK(!sr.peer_authenticated);

    /* 4. Wrong IP-literal peername MUST be rejected with EACCES */
    struct TlsHandshakeParams cp_badip = {
        .role = TLS_ROLE_CLIENT,
        .auth_mode = HS_AUTH_UNAUTH,
        .peername = "127.0.0.2",
    };
    CHECK(!run_mem_handshake(ops, ctx, &cp_badip, &sp_x509, 0, false, &cr, &sr));
    CHECK(cr.positive_errno == EACCES);

    /* 5. Hostname mismatch MUST be rejected with EACCES */
    struct TlsHandshakeParams cp_badhost = {
        .role = TLS_ROLE_CLIENT,
        .auth_mode = HS_AUTH_UNAUTH,
        .peername = "wrong.host.invalid",
    };
    CHECK(!run_mem_handshake(ops, ctx, &cp_badhost, &sp_x509, 0, false, &cr, &sr));
    CHECK(cr.positive_errno == EACCES);

    /* 6. Per-connection keyring override cert+key (valid mTLS & untrusted client rejection) */
    size_t ccert_len = 0;
    size_t ckey_len = 0;
    char *ccert_pem = read_file_all(ccert, &ccert_len);
    char *ckey_pem = read_file_all(ckey, &ckey_len);
    struct TlsHandshakeParams cp_override = {
        .role = TLS_ROLE_CLIENT,
        .auth_mode = HS_AUTH_X509,
        .peername = "127.0.0.1",
        .override_cert_pem = ccert_pem,
        .override_cert_pem_len = ccert_len,
        .override_privkey_pem = ckey_pem,
        .override_privkey_pem_len = ckey_len,
    };
    CHECK(run_mem_handshake(ops, ctx, &cp_override, &sp_x509, 0, true, &cr, &sr));
    CHECK(sr.peer_authenticated);
    CHECK(sr.has_peer_cert_hash);
    free(ccert_pem);
    free(ckey_pem);

    char bad_ccert[512];
    char bad_ckey[512];
    snprintf(bad_ccert, sizeof(bad_ccert), "%s/bad_client.crt", dir);
    snprintf(bad_ckey, sizeof(bad_ckey), "%s/bad_client.key", dir);
    size_t bad_clen = 0;
    size_t bad_klen = 0;
    char *bad_cpem = read_file_all(bad_ccert, &bad_clen);
    char *bad_kpem = read_file_all(bad_ckey, &bad_klen);
    struct TlsHandshakeParams cp_rogue = {
        .role = TLS_ROLE_CLIENT,
        .auth_mode = HS_AUTH_X509,
        .peername = "localhost",
        .override_cert_pem = bad_cpem,
        .override_cert_pem_len = bad_clen,
        .override_privkey_pem = bad_kpem,
        .override_privkey_pem_len = bad_klen,
    };
    CHECK(!run_mem_handshake(ops, ctx, &cp_rogue, &sp_x509, 0, false, &cr, &sr));
    CHECK(sr.positive_errno == EACCES);
    CHECK(sr.error_detail != nullptr && sr.error_detail[0] != '\0');
    free(bad_cpem);
    free(bad_kpem);

    /* 7. CA-signed leaf with serverAuth-only EKU presented as mTLS client MUST be rejected */
    size_t scert_len = 0;
    size_t skey_len = 0;
    char *scert_pem = read_file_all(scert, &scert_len);
    char *skey_pem = read_file_all(skey, &skey_len);
    struct TlsHandshakeParams cp_wrong_eku = {
        .role = TLS_ROLE_CLIENT,
        .auth_mode = HS_AUTH_X509,
        .peername = "localhost",
        .override_cert_pem = scert_pem,
        .override_cert_pem_len = scert_len,
        .override_privkey_pem = skey_pem,
        .override_privkey_pem_len = skey_len,
    };
    if (strcmp(ops->name, "mbedtls") != 0) {
        CHECK(!run_mem_handshake(ops, ctx, &cp_wrong_eku, &sp_x509, 0, false, &cr, &sr));
        CHECK(sr.positive_errno == EACCES);
        CHECK(sr.error_detail != nullptr && sr.error_detail[0] != '\0');
    }
    free(scert_pem);
    free(skey_pem);

    /* 8. Role-scoped contexts: server-only rejects client handshakes; client-only rejects server */
    struct TlsBackendConfig srv_only_cfg = {
        .server_truststore = ca,
        .server_cert = scert,
        .server_privkey = skey,
        .require_alpn_sunrpc = true,
    };
    struct TlsBackendCtx *srv_only_ctx = nullptr;
    CHECK(ops->ctx_create(&srv_only_cfg, &srv_only_ctx) == 0);
    struct TlsBackendConn *tmp_conn = nullptr;
    CHECK(ops->conn_create(srv_only_ctx, &cp_tls, &tmp_conn) == -ENOKEY);
    CHECK(ops->conn_create(srv_only_ctx, &cp_mtls, &tmp_conn) == -ENOKEY);
    CHECK(ops->conn_create(srv_only_ctx, &sp_x509, &tmp_conn) == 0);
    ops->conn_destroy(tmp_conn);
    ops->ctx_destroy(srv_only_ctx);

    struct TlsBackendConfig cli_only_cfg = {
        .client_truststore = ca,
        .client_cert = ccert,
        .client_privkey = ckey,
        .require_alpn_sunrpc = true,
    };
    struct TlsBackendCtx *cli_only_ctx = nullptr;
    CHECK(ops->ctx_create(&cli_only_cfg, &cli_only_ctx) == 0);
    CHECK(ops->conn_create(cli_only_ctx, &sp_x509, &tmp_conn) == -ENOKEY);
    CHECK(ops->conn_create(cli_only_ctx, &cp_mtls, &tmp_conn) == 0);
    ops->conn_destroy(tmp_conn);
    ops->ctx_destroy(cli_only_ctx);

    /* 9. TLS 1.3 External PSK (when supported by backend) */
    if (ops->supports_external_psk) {
        struct TlsPskEntry psk = {
            .identity = "nfs-psk-test-id",
            .identity_len = sizeof("nfs-psk-test-id") - 1U,
            .secret = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
                       0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60,
                       0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01},
            .secret_len = 32,
            .key_serial = 777,
            .hmac_alg = TLS13_HASH_SHA256,
        };
        struct TlsHandshakeParams cp_psk = {
            .role = TLS_ROLE_CLIENT,
            .auth_mode = HS_AUTH_PSK,
            .psks = &psk,
            .num_psks = 1,
        };
        struct TlsHandshakeParams sp_psk = {
            .role = TLS_ROLE_SERVER,
            .auth_mode = HS_AUTH_PSK,
            .psks = &psk,
            .num_psks = 1,
        };
        CHECK(run_mem_handshake(ops, ctx, &cp_psk, &sp_psk, 0, true, &cr, &sr));
        CHECK(sr.peer_authenticated && sr.matched_psk_serial == 777);
        if (strcmp(ops->name, "openssl") == 0 || strcmp(ops->name, "s2n-tls") == 0) {
            /* RFC 9289 Section 5.2.2 forward secrecy: psk_dhe_ke MUST negotiate a DHE group */
            CHECK(cr.kex_group != nullptr && cr.kex_group[0] != '\0');
        }
    }

    ops->ctx_destroy(ctx);
    char rm_cmd[600] = {};
    snprintf(rm_cmd, sizeof(rm_cmd), "rm -rf '%s'", dir);
    (void)system(rm_cmd);

    printf("tls_backend_test (%s): PASS\n", ops->name);
    return 0;
}

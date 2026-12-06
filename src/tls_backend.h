/*
 * Unified sans-I/O TLS 1.3 backend interface for kettles.
 *
 * Every TLS backend contender (s2n-tls, OpenSSL 3.5, GnuTLS 3.8, mbedTLS 3.6,
 * AWS-LC 5.14) implements this identical contract:
 *   - Strictly TLS 1.3 only (RFC 9289 Section 4.1)
 *   - ALPN "sunrpc" negotiation (configurable strict/optional)
 *   - Zero post-handshake NewSessionTicket emission on server side
 *     (avoids Linux 6.18 xprtsock.c 2-byte/workqueue drain bug & keeps rec_seq=0)
 *   - Zero blocking syscalls or socket ownership (100% caller-owned rx/tx buffers
 *     driven by our raw Linux 6.18 io_uring reactor)
 *   - Exact kTLS TX/RX crypto_info extraction (AES-128-GCM, AES-256-GCM,
 *     CHACHA20-POLY1305, AES-128-CCM)
 *   - Full X.509 server-auth, mTLS (optional client cert on server, keyring/default
 *     cert on client), and TLS 1.3 External PSK (where supported by backend)
 */
#ifndef KETTLES_TLS_BACKEND_H
#define KETTLES_TLS_BACKEND_H

#include "c23_defs.h"
#include "tls13_kdf.h"
#include "uapi_618.h"

#include <stddef.h>
#include <stdint.h>

constexpr char KETTLES_ALPN_SUNRPC[] = "sunrpc";
constexpr size_t KETTLES_MAX_PSK_SECRET = 64;
constexpr size_t KETTLES_MAX_PSK_ID = 256;
constexpr size_t KETTLES_MAX_PSKS = 5;

enum TlsRole : uint8_t {
    TLS_ROLE_CLIENT = 1,
    TLS_ROLE_SERVER = 2,
};

enum TlsStepStatus : uint8_t {
    TLS_STEP_WANT_READ = 0,
    TLS_STEP_WANT_WRITE = 1,
    TLS_STEP_COMPLETE = 2,
    TLS_STEP_ERROR = 3,
};

struct TlsBuffer {
    uint8_t *data;
    size_t len; /* valid bytes currently in data[0..len) */
    size_t pos; /* read cursor for rx (bytes consumed by TLS engine) */
    size_t cap; /* allocated buffer capacity */
};

struct TlsPskEntry {
    uint8_t identity[KETTLES_MAX_PSK_ID];
    uint16_t identity_len;
    uint8_t secret[KETTLES_MAX_PSK_SECRET];
    uint16_t secret_len;
    uint32_t key_serial;
    enum Tls13HashAlg hmac_alg;
};

struct TlsBackendConfig {
    /* Client credentials & trust */
    const char *client_truststore;
    const char *client_cert;
    const char *client_privkey;
    const char *client_crl;

    /* Server credentials & trust (for mTLS verification) */
    const char *server_truststore;
    const char *server_cert;
    const char *server_privkey;
    const char *server_crl;

    /* RFC 9289 options */
    bool require_alpn_sunrpc;
    bool allow_psk_fallback;
};

struct TlsHandshakeParams {
    enum TlsRole role;
    enum HandshakeAuthMode auth_mode;
    const char *peername; /* Client SNI + hostname verification (nullable) */

    /* Optional per-handshake X.509 PEM override loaded from Linux kernel keyring */
    const char *override_cert_pem;
    size_t override_cert_pem_len;
    const char *override_privkey_pem;
    size_t override_privkey_pem_len;

    /* Optional TLS 1.3 external PSKs loaded from Linux kernel keyring */
    const struct TlsPskEntry *psks;
    size_t num_psks;
};

struct TlsHandshakeResult {
    struct KtlsCryptoBlob tx_blob;
    struct KtlsCryptoBlob rx_blob;
    const char *kex_group;    /* static/backend-owned group name (nullable) */
    const char *error_detail; /* static/backend-owned error string (nullable) */
    enum Tls13CipherSuite cipher_suite;
    uint32_t positive_errno;     /* 0 on success; EACCES/ENOKEY/EIO on error */
    uint32_t matched_psk_serial; /* non-zero if PSK authenticated */
    uint8_t peer_cert_sha256[32];
    bool peer_authenticated;
    bool has_peer_cert_hash;
};

struct TlsBackendCtx;
struct TlsBackendConn;

struct TlsBackendOps {
    const char *name;
    bool supports_external_psk;

    int (*ctx_create)(const struct TlsBackendConfig cfg[restrict static 1],
                      struct TlsBackendCtx **out_ctx);
    void (*ctx_destroy)(struct TlsBackendCtx *ctx);

    int (*conn_create)(struct TlsBackendCtx *ctx,
                       const struct TlsHandshakeParams params[restrict static 1],
                       struct TlsBackendConn **out_conn);
    void (*conn_destroy)(struct TlsBackendConn *conn);

    /*
     * Advance the TLS 1.3 handshake state machine using caller-owned buffers:
     *   - Reads from rx->data[rx->pos .. rx->len), advancing rx->pos.
     *   - Appends outbound TLS records into tx->data[tx->len .. tx->cap), advancing tx->len.
     */
    enum TlsStepStatus (*conn_step)(struct TlsBackendConn *conn,
                                    struct TlsBuffer rx[restrict static 1],
                                    struct TlsBuffer tx[restrict static 1],
                                    struct TlsHandshakeResult res[restrict static 1]);
};

/* Provided by the selected backend compilation unit (src/backends/tls_<backend>.c). */
[[nodiscard]] const struct TlsBackendOps *kettles_tls_backend_ops(void);

#endif /* KETTLES_TLS_BACKEND_H */

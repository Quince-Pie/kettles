/*
 * Pure C23 RFC 8446 Section 7.1 TLS 1.3 Key Derivation (SHA-256 / SHA-384 /
 * HMAC / HKDF-Expand-Label) + Linux 6.18 kTLS crypto_info builder.
 *
 * Self-contained with zero crypto library dependencies, verified against
 * RFC 8448 test vectors, and guaranteed secret wiping via C23 memset_explicit().
 */
#ifndef KETTLES_TLS13_KDF_H
#define KETTLES_TLS13_KDF_H

#include "c23_defs.h"
#include "uapi_618.h"

#include <stddef.h>
#include <stdint.h>

constexpr size_t TLS13_MAX_SECRET_LEN = 48; /* SHA-384 */
constexpr size_t TLS13_IV_LEN = 12;

/* IANA TLS 1.3 cipher suite identifiers (RFC 8446 Appendix B.4) */
enum Tls13CipherSuite : uint16_t {
    TLS13_CS_UNKNOWN = 0x0000,
    TLS13_CS_AES_128_GCM_SHA256 = 0x1301,
    TLS13_CS_AES_256_GCM_SHA384 = 0x1302,
    TLS13_CS_CHACHA20_POLY1305_SHA256 = 0x1303,
    TLS13_CS_AES_128_CCM_SHA256 = 0x1304,
};

enum Tls13HashAlg : uint8_t {
    TLS13_HASH_SHA256 = 1,
    TLS13_HASH_SHA384 = 2,
};

struct Tls13AppSecrets {
    uint8_t client_traffic_secret[TLS13_MAX_SECRET_LEN];
    uint8_t server_traffic_secret[TLS13_MAX_SECRET_LEN];
    uint8_t client_secret_len;
    uint8_t server_secret_len;
    bool has_client_secret;
    bool has_server_secret;
};

/* Pure C23 SHA-256 and SHA-384 one-shot hashes */
void kdf_sha256(const uint8_t *data, size_t len, uint8_t digest[restrict static 32]);
void kdf_sha384(const uint8_t *data, size_t len, uint8_t digest[restrict static 48]);

/* HMAC-SHA256 (writes 32B) / HMAC-SHA384 (writes 48B) */
void kdf_hmac(enum Tls13HashAlg alg, const uint8_t *key, size_t key_len, const uint8_t *msg,
              size_t msg_len, uint8_t out[restrict static 48]);

/*
 * RFC 8446 Section 7.1 HKDF-Expand-Label(Secret, Label, Context, Length).
 * Prepends "tls13 " to `label` automatically. Supports Length <= 48.
 * Returns 0 on success or -EINVAL.
 */
[[nodiscard]] int kdf_tls13_hkdf_expand_label(enum Tls13HashAlg alg, const uint8_t *secret,
                                              size_t secret_len, const char *label,
                                              const uint8_t *context, size_t context_len,
                                              size_t out_len, uint8_t *restrict out);

/*
 * Parse an NSS Key Log line (e.g. from s2n_config_set_key_log_cb or
 * SSL_CTX_set_keylog_callback) and capture CLIENT_TRAFFIC_SECRET_0 or
 * SERVER_TRAFFIC_SECRET_0 into `secrets`. Ignores unrelated labels cleanly.
 */
void kdf_parse_nss_keylog_line(const char *line, size_t len,
                               struct Tls13AppSecrets secrets[restrict static 1]);

/*
 * Build Linux 6.18 kTLS crypto_info struct from raw TLS 1.3 traffic key + 12-byte IV
 * + 64-bit host-order sequence number (converted to 8-byte big-endian rec_seq).
 * Handles exact Linux 6.18 salt||iv layout:
 *   - AES-GCM-128 / AES-GCM-256 / AES-CCM-128: salt = iv[0..3], iv = iv[4..11]
 *   - CHACHA20-POLY1305: iv = iv[0..11], salt_size = 0
 * Returns 0 on success or -EINVAL / -EOPNOTSUPP.
 */
[[nodiscard]] int kdf_build_ktls_blob_from_key_iv(enum Tls13CipherSuite suite, const uint8_t *key,
                                                  size_t key_len,
                                                  const uint8_t iv[restrict static 12],
                                                  uint64_t rec_seq,
                                                  struct KtlsCryptoBlob out[restrict static 1]);

/*
 * Derive TLS 1.3 key + 12-byte IV from `traffic_secret` via HKDF-Expand-Label
 * and populate Linux 6.18 `struct KtlsCryptoBlob`. Wipes intermediate key material.
 */
[[nodiscard]] int kdf_derive_ktls_blob(enum Tls13CipherSuite suite, const uint8_t *traffic_secret,
                                       size_t secret_len, uint64_t rec_seq,
                                       struct KtlsCryptoBlob out[restrict static 1]);

/* Securely wipe Tls13AppSecrets and KtlsCryptoBlob using C23 memset_explicit(). */
void kdf_wipe_secrets(struct Tls13AppSecrets secrets[restrict static 1]);
void kdf_wipe_blob(struct KtlsCryptoBlob blob[restrict static 1]);

#endif /* KETTLES_TLS13_KDF_H */

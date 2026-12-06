/*
 * Unit tests for pure C23 SHA-256, SHA-384, HMAC, RFC 8446 HKDF-Expand-Label
 * (verified against RFC 8448 Section 3 vectors), NSS keylog parsing, and
 * Linux 6.18 kTLS crypto_info struct layouts.
 */
#include "tls13_kdf.h"

#include "test_check.h"
#include <stdio.h>
#include <string.h>

static void hex_to_bytes(const char *hex, uint8_t *out, size_t nbytes)
{
    for (size_t i = 0; i < nbytes; ++i) {
        unsigned int v = 0;
        int matched = sscanf(hex + (i * 2U), "%2x", &v);
        CHECK(matched == 1);
        out[i] = (uint8_t)v;
    }
}

static void test_sha256_and_sha384(void)
{
    /* NIST FIPS 180-4 "abc" vectors */
    static constexpr uint8_t msg[3] = {'a', 'b', 'c'};
    uint8_t d256[32] = {};
    uint8_t exp256[32] = {};
    kdf_sha256(msg, sizeof(msg), d256);
    hex_to_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp256, 32);
    CHECK(memcmp(d256, exp256, 32) == 0);

    uint8_t d384[48] = {};
    uint8_t exp384[48] = {};
    kdf_sha384(msg, sizeof(msg), d384);
    hex_to_bytes("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                 "8086072ba1e7cc2358baeca134c825a7",
                 exp384, 48);
    CHECK(memcmp(d384, exp384, 48) == 0);
}

static void test_rfc8448_hkdf_expand_label(void)
{
    /*
     * RFC 8448 Section 3 (Simple 1-RTT Handshake) official vector:
     *   client_application_traffic_secret_0 -> 16-byte AES-128-GCM key + 12-byte IV
     */
    uint8_t secret[32] = {};
    hex_to_bytes("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5", secret, 32);

    uint8_t exp_key[16] = {};
    uint8_t exp_iv[12] = {};
    hex_to_bytes("17422dda596ed5d9acd890e3c63f5051", exp_key, 16);
    hex_to_bytes("5b78923dee08579033e523d9", exp_iv, 12);

    uint8_t got_key[16] = {};
    uint8_t got_iv[12] = {};
    CHECK(kdf_tls13_hkdf_expand_label(TLS13_HASH_SHA256, secret, 32, "key", nullptr, 0, 16,
                                      got_key) == 0);
    CHECK(kdf_tls13_hkdf_expand_label(TLS13_HASH_SHA256, secret, 32, "iv", nullptr, 0, 12,
                                      got_iv) == 0);
    CHECK(memcmp(got_key, exp_key, 16) == 0);
    CHECK(memcmp(got_iv, exp_iv, 12) == 0);

    /* Verify Linux 6.18 kTLS AES-128-GCM blob layout: salt=iv[0..3], iv=iv[4..11] */
    struct KtlsCryptoBlob blob = {};
    CHECK(kdf_derive_ktls_blob(TLS13_CS_AES_128_GCM_SHA256, secret, 32, 0x0102030405060708ULL,
                               &blob) == 0);
    CHECK(blob.len == sizeof(struct K618Tls12AesGcm128));
    CHECK(blob.u.gcm128.info.version == KTLS_VER_1_3);
    CHECK(blob.u.gcm128.info.cipher_type == KTLS_CIPHER_AES_GCM_128);
    CHECK(memcmp(blob.u.gcm128.salt, exp_iv, 4) == 0);
    CHECK(memcmp(blob.u.gcm128.iv, exp_iv + 4, 8) == 0);
    CHECK(memcmp(blob.u.gcm128.key, exp_key, 16) == 0);
    static constexpr uint8_t exp_seq[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    CHECK(memcmp(blob.u.gcm128.rec_seq, exp_seq, 8) == 0);

    /* Verify ChaCha20-Poly1305 layout: full 12-byte IV, salt_size == 0 */
    struct KtlsCryptoBlob ch = {};
    CHECK(kdf_derive_ktls_blob(TLS13_CS_CHACHA20_POLY1305_SHA256, secret, 32, 0, &ch) == 0);
    CHECK(ch.len == sizeof(struct K618Tls12ChaCha20Poly1305));
    CHECK(ch.u.chacha.info.cipher_type == KTLS_CIPHER_CHACHA20_POLY1305);
    CHECK(memcmp(ch.u.chacha.iv, exp_iv, 12) == 0);

    /* Verify AES-256-GCM-SHA384 derives cleanly from 48-byte secret */
    uint8_t sec48[48] = {};
    for (size_t i = 0; i < 48; ++i) {
        sec48[i] = (uint8_t)(i + 1U);
    }
    struct KtlsCryptoBlob g256 = {};
    CHECK(kdf_derive_ktls_blob(TLS13_CS_AES_256_GCM_SHA384, sec48, 48, 7, &g256) == 0);
    CHECK(g256.len == sizeof(struct K618Tls12AesGcm256));
    CHECK(g256.u.gcm256.info.cipher_type == KTLS_CIPHER_AES_GCM_256);
    CHECK(g256.u.gcm256.rec_seq[7] == 7U);

    /* Reject mismatched secret length */
    CHECK(kdf_derive_ktls_blob(TLS13_CS_AES_256_GCM_SHA384, secret, 32, 0, &g256) < 0);

    kdf_wipe_blob(&blob);
    kdf_wipe_blob(&ch);
    kdf_wipe_blob(&g256);
}

static void test_nss_keylog_parser(void)
{
    struct Tls13AppSecrets s = {};
    const char *c_line = "CLIENT_TRAFFIC_SECRET_0 "
                         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f "
                         "9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5";
    const char *s_line = "SERVER_TRAFFIC_SECRET_0 "
                         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f "
                         "a11ce9f1e4f60000000000000000000000000000000000000000000000000001"
                         "2233445566778899aabbccddeeff0011";
    const char *other = "SERVER_HANDSHAKE_TRAFFIC_SECRET "
                        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f "
                        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    kdf_parse_nss_keylog_line(other, strlen(other), &s);
    CHECK(!s.has_client_secret && !s.has_server_secret);

    kdf_parse_nss_keylog_line(c_line, strlen(c_line), &s);
    CHECK(s.has_client_secret && s.client_secret_len == 32U);
    CHECK(s.client_traffic_secret[0] == 0x9EU && s.client_traffic_secret[31] == 0xA5U);

    kdf_parse_nss_keylog_line(s_line, strlen(s_line), &s);
    CHECK(s.has_server_secret && s.server_secret_len == 48U);
    CHECK(s.server_traffic_secret[0] == 0xA1U && s.server_traffic_secret[47] == 0x11U);

    kdf_wipe_secrets(&s);
    CHECK(!s.has_client_secret && !s.has_server_secret);
}

int main(void)
{
    test_sha256_and_sha384();
    test_rfc8448_hkdf_expand_label();
    test_nss_keylog_parser();
    printf("kdf_test: PASS\n");
    return 0;
}

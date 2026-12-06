#include "tls13_kdf.h"
#include "profile.h"

#include <errno.h>
#include <stdbit.h>
#include <string.h>

#if defined(__x86_64__)
#include <immintrin.h>
#endif

[[nodiscard]] static inline uint32_t rotr32(uint32_t x, unsigned n) KTLS_UNSEQUENCED
{
    return (x >> n) | (x << (32U - n));
}

[[nodiscard]] static inline uint64_t rotr64(uint64_t x, unsigned n) KTLS_UNSEQUENCED
{
    return (x >> n) | (x << (64U - n));
}

[[nodiscard]] static inline uint32_t load_be32(const uint8_t p[restrict static 4]) KTLS_UNSEQUENCED
{
    uint32_t v = 0;
    memcpy(&v, p, sizeof(v));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap32(v);
#else
    return v;
#endif
}

[[nodiscard]] static inline uint64_t load_be64(const uint8_t p[restrict static 8]) KTLS_UNSEQUENCED
{
    uint64_t v = 0;
    memcpy(&v, p, sizeof(v));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return __builtin_bswap64(v);
#else
    return v;
#endif
}

static inline void store_be32(uint8_t p[restrict static 4], uint32_t v)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap32(v);
#endif
    memcpy(p, &v, sizeof(v));
}

static inline void store_be64(uint8_t p[restrict static 8], uint64_t v)
{
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    v = __builtin_bswap64(v);
#endif
    memcpy(p, &v, sizeof(v));
}

#if defined(__x86_64__)
static bool g_cpu_has_shani = false;
static bool g_cpu_has_ssse3 = false;
static bool g_cpu_has_avx2 = false;
static bool g_cpu_has_avx512vl = false;

[[nodiscard]] static inline bool cpu_has_shani(void)
{
    return g_cpu_has_shani;
}

[[nodiscard]] static inline bool cpu_has_ssse3(void)
{
    return g_cpu_has_ssse3;
}

[[nodiscard]] static inline bool cpu_has_avx2(void)
{
    return g_cpu_has_avx2;
}

[[nodiscard]] static inline bool cpu_has_avx512vl(void)
{
    return g_cpu_has_avx512vl;
}
#endif

/* ============================================================================
 * FIPS 180-4 SHA-256 (Runtime-Dispatched x86 SHA-NI + Unrolled Scalar Fallback)
 * ============================================================================ */

alignas(16) static constexpr uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U,
    0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU,
    0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU,
    0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU, 0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU,
    0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U, 0x19a4c116U,
    0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U,
    0xc67178f2U,
};

static constexpr uint32_t SHA256_IV[8] = {
    0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
    0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
};

struct Sha256Ctx {
    uint32_t h[8];
    uint8_t buf[64];
    uint64_t total_len;
    size_t buf_len;
};

[[gnu::always_inline]] static inline void sha256_rnd(uint32_t a, uint32_t b, uint32_t c,
                                                     uint32_t *d, uint32_t e, uint32_t f,
                                                     uint32_t g, uint32_t *h, uint32_t k,
                                                     uint32_t wv)
{
    uint32_t t1 =
        *h + (rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)) + (g ^ (e & (f ^ g))) + k + wv;
    uint32_t t2 = (rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)) + ((a & b) | (c & (a | b)));
    *d += t1;
    *h = t1 + t2;
}

[[gnu::always_inline]] static inline uint32_t sha256_w_up(uint32_t w[restrict static 16],
                                                          size_t idx)
{
    uint32_t w1 = w[(idx + 1U) & 15U];
    uint32_t w14 = w[(idx + 14U) & 15U];
    w[idx] += (rotr32(w1, 7) ^ rotr32(w1, 18) ^ (w1 >> 3)) + w[(idx + 9U) & 15U] +
              (rotr32(w14, 17) ^ rotr32(w14, 19) ^ (w14 >> 10));
    return w[idx];
}

static void sha256_compress_words_scalar(uint32_t h[restrict static 8],
                                         const uint32_t in_w[restrict static 16])
{
    uint32_t w[16];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = in_w[i];
    }

    uint32_t a = h[0];
    uint32_t b = h[1];
    uint32_t c = h[2];
    uint32_t d = h[3];
    uint32_t e = h[4];
    uint32_t f = h[5];
    uint32_t g = h[6];
    uint32_t hh = h[7];

    sha256_rnd(a, b, c, &d, e, f, g, &hh, SHA256_K[0], w[0]);
    sha256_rnd(hh, a, b, &c, d, e, f, &g, SHA256_K[1], w[1]);
    sha256_rnd(g, hh, a, &b, c, d, e, &f, SHA256_K[2], w[2]);
    sha256_rnd(f, g, hh, &a, b, c, d, &e, SHA256_K[3], w[3]);
    sha256_rnd(e, f, g, &hh, a, b, c, &d, SHA256_K[4], w[4]);
    sha256_rnd(d, e, f, &g, hh, a, b, &c, SHA256_K[5], w[5]);
    sha256_rnd(c, d, e, &f, g, hh, a, &b, SHA256_K[6], w[6]);
    sha256_rnd(b, c, d, &e, f, g, hh, &a, SHA256_K[7], w[7]);

    sha256_rnd(a, b, c, &d, e, f, g, &hh, SHA256_K[8], w[8]);
    sha256_rnd(hh, a, b, &c, d, e, f, &g, SHA256_K[9], w[9]);
    sha256_rnd(g, hh, a, &b, c, d, e, &f, SHA256_K[10], w[10]);
    sha256_rnd(f, g, hh, &a, b, c, d, &e, SHA256_K[11], w[11]);
    sha256_rnd(e, f, g, &hh, a, b, c, &d, SHA256_K[12], w[12]);
    sha256_rnd(d, e, f, &g, hh, a, b, &c, SHA256_K[13], w[13]);
    sha256_rnd(c, d, e, &f, g, hh, a, &b, SHA256_K[14], w[14]);
    sha256_rnd(b, c, d, &e, f, g, hh, &a, SHA256_K[15], w[15]);

    for (size_t r = 16; r < 64; r += 16) {
        sha256_rnd(a, b, c, &d, e, f, g, &hh, SHA256_K[r + 0], sha256_w_up(w, 0U));
        sha256_rnd(hh, a, b, &c, d, e, f, &g, SHA256_K[r + 1], sha256_w_up(w, 1U));
        sha256_rnd(g, hh, a, &b, c, d, e, &f, SHA256_K[r + 2], sha256_w_up(w, 2U));
        sha256_rnd(f, g, hh, &a, b, c, d, &e, SHA256_K[r + 3], sha256_w_up(w, 3U));
        sha256_rnd(e, f, g, &hh, a, b, c, &d, SHA256_K[r + 4], sha256_w_up(w, 4U));
        sha256_rnd(d, e, f, &g, hh, a, b, &c, SHA256_K[r + 5], sha256_w_up(w, 5U));
        sha256_rnd(c, d, e, &f, g, hh, a, &b, SHA256_K[r + 6], sha256_w_up(w, 6U));
        sha256_rnd(b, c, d, &e, f, g, hh, &a, SHA256_K[r + 7], sha256_w_up(w, 7U));

        sha256_rnd(a, b, c, &d, e, f, g, &hh, SHA256_K[r + 8], sha256_w_up(w, 8U));
        sha256_rnd(hh, a, b, &c, d, e, f, &g, SHA256_K[r + 9], sha256_w_up(w, 9U));
        sha256_rnd(g, hh, a, &b, c, d, e, &f, SHA256_K[r + 10], sha256_w_up(w, 10U));
        sha256_rnd(f, g, hh, &a, b, c, d, &e, SHA256_K[r + 11], sha256_w_up(w, 11U));
        sha256_rnd(e, f, g, &hh, a, b, c, &d, SHA256_K[r + 12], sha256_w_up(w, 12U));
        sha256_rnd(d, e, f, &g, hh, a, b, &c, SHA256_K[r + 13], sha256_w_up(w, 13U));
        sha256_rnd(c, d, e, &f, g, hh, a, &b, SHA256_K[r + 14], sha256_w_up(w, 14U));
        sha256_rnd(b, c, d, &e, f, g, hh, &a, SHA256_K[r + 15], sha256_w_up(w, 15U));
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

static void sha256_compress_scalar(uint32_t h[restrict static 8],
                                   const uint8_t block[restrict static 64])
{
    uint32_t w[16];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = load_be32(block + (i * 4U));
    }
    sha256_compress_words_scalar(h, w);
}

#if defined(__x86_64__)
[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_ni_4r(__m128i *st0, __m128i *st1, __m128i msg)
{
    *st1 = _mm_sha256rnds2_epu32(*st1, *st0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    *st0 = _mm_sha256rnds2_epu32(*st0, *st1, msg);
}

[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_ni_grp(const __m128i *k_ptr, size_t kidx, __m128i *state0, __m128i *state1, __m128i cur,
              __m128i *nxt, __m128i prev, __m128i *upd)
{
    __m128i msg = _mm_add_epi32(cur, _mm_load_si128(&k_ptr[kidx]));
    *state1 = _mm_sha256rnds2_epu32(*state1, *state0, msg);
    *nxt = _mm_add_epi32(*nxt, _mm_alignr_epi8(cur, prev, 4));
    *nxt = _mm_sha256msg2_epu32(*nxt, cur);
    *upd = _mm_sha256msg1_epu32(*upd, cur);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    *state0 = _mm_sha256rnds2_epu32(*state0, *state1, msg);
}

[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_ni_grp2_tail(const __m128i *k_ptr, size_t kidx, __m128i *st0a, __m128i *st1a, __m128i ca,
                    __m128i *na, __m128i pa, __m128i *ua, __m128i *st0b, __m128i *st1b, __m128i cb,
                    __m128i *nb, __m128i pb, __m128i *ub)
{
    sha256_ni_4r(st0a, st1a, _mm_add_epi32(ca, _mm_load_si128(&k_ptr[kidx])));
    *na = _mm_add_epi32(*na, _mm_alignr_epi8(ca, pa, 4));
    *na = _mm_sha256msg2_epu32(*na, ca);
    *ua = _mm_sha256msg1_epu32(*ua, ca);
    sha256_ni_4r(st0b, st1b, _mm_add_epi32(cb, _mm_load_si128(&k_ptr[kidx])));
    *nb = _mm_add_epi32(*nb, _mm_alignr_epi8(cb, pb, 4));
    *nb = _mm_sha256msg2_epu32(*nb, cb);
    *ub = _mm_sha256msg1_epu32(*ub, cb);
}

[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_ni_rounds_16_63_2x(const __m128i *k_ptr, __m128i *st0a, __m128i *st1a, __m128i m0a,
                          __m128i m1a, __m128i m2a, __m128i m3a, __m128i *st0b, __m128i *st1b,
                          __m128i m0b, __m128i m1b, __m128i m2b, __m128i m3b)
{
    sha256_ni_grp2_tail(k_ptr, 4, st0a, st1a, m0a, &m1a, m3a, &m3a, st0b, st1b, m0b, &m1b, m3b,
                        &m3b);
    sha256_ni_grp2_tail(k_ptr, 5, st0a, st1a, m1a, &m2a, m0a, &m0a, st0b, st1b, m1b, &m2b, m0b,
                        &m0b);
    sha256_ni_grp2_tail(k_ptr, 6, st0a, st1a, m2a, &m3a, m1a, &m1a, st0b, st1b, m2b, &m3b, m1b,
                        &m1b);
    sha256_ni_grp2_tail(k_ptr, 7, st0a, st1a, m3a, &m0a, m2a, &m2a, st0b, st1b, m3b, &m0b, m2b,
                        &m2b);
    sha256_ni_grp2_tail(k_ptr, 8, st0a, st1a, m0a, &m1a, m3a, &m3a, st0b, st1b, m0b, &m1b, m3b,
                        &m3b);
    sha256_ni_grp2_tail(k_ptr, 9, st0a, st1a, m1a, &m2a, m0a, &m0a, st0b, st1b, m1b, &m2b, m0b,
                        &m0b);
    sha256_ni_grp2_tail(k_ptr, 10, st0a, st1a, m2a, &m3a, m1a, &m1a, st0b, st1b, m2b, &m3b, m1b,
                        &m1b);
    sha256_ni_grp2_tail(k_ptr, 11, st0a, st1a, m3a, &m0a, m2a, &m2a, st0b, st1b, m3b, &m0b, m2b,
                        &m2b);
    sha256_ni_grp2_tail(k_ptr, 12, st0a, st1a, m0a, &m1a, m3a, &m3a, st0b, st1b, m0b, &m1b, m3b,
                        &m3b);

    sha256_ni_4r(st0a, st1a, _mm_add_epi32(m1a, _mm_load_si128(&k_ptr[13])));
    m2a = _mm_sha256msg2_epu32(_mm_add_epi32(m2a, _mm_alignr_epi8(m1a, m0a, 4)), m1a);
    sha256_ni_4r(st0b, st1b, _mm_add_epi32(m1b, _mm_load_si128(&k_ptr[13])));
    m2b = _mm_sha256msg2_epu32(_mm_add_epi32(m2b, _mm_alignr_epi8(m1b, m0b, 4)), m1b);

    sha256_ni_4r(st0a, st1a, _mm_add_epi32(m2a, _mm_load_si128(&k_ptr[14])));
    m3a = _mm_sha256msg2_epu32(_mm_add_epi32(m3a, _mm_alignr_epi8(m2a, m1a, 4)), m2a);
    sha256_ni_4r(st0b, st1b, _mm_add_epi32(m2b, _mm_load_si128(&k_ptr[14])));
    m3b = _mm_sha256msg2_epu32(_mm_add_epi32(m3b, _mm_alignr_epi8(m2b, m1b, 4)), m2b);

    sha256_ni_4r(st0a, st1a, _mm_add_epi32(m3a, _mm_load_si128(&k_ptr[15])));
    sha256_ni_4r(st0b, st1b, _mm_add_epi32(m3b, _mm_load_si128(&k_ptr[15])));
}

[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_shani_compress_vecs(__m128i s0[restrict static 1], __m128i s1[restrict static 1], __m128i m0,
                           __m128i m1, __m128i m2, __m128i m3)
{
    const __m128i *k_ptr = (const __m128i *)SHA256_K;
    __m128i state0 = *s0;
    __m128i state1 = *s1;
    const __m128i abef_save = state0;
    const __m128i cdgh_save = state1;
    __m128i msg;

    /* Rounds 0..3 */
    msg = _mm_add_epi32(m0, _mm_load_si128(&k_ptr[0]));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    /* Rounds 4..7 */
    msg = _mm_add_epi32(m1, _mm_load_si128(&k_ptr[1]));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    m0 = _mm_sha256msg1_epu32(m0, m1);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    /* Rounds 8..11 */
    msg = _mm_add_epi32(m2, _mm_load_si128(&k_ptr[2]));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    m1 = _mm_sha256msg1_epu32(m1, m2);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    /* Rounds 12..15 */
    msg = _mm_add_epi32(m3, _mm_load_si128(&k_ptr[3]));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    m0 = _mm_add_epi32(m0, _mm_alignr_epi8(m3, m2, 4));
    m0 = _mm_sha256msg2_epu32(m0, m3);
    m2 = _mm_sha256msg1_epu32(m2, m3);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    sha256_ni_grp(k_ptr, 4U, &state0, &state1, m0, &m1, m3, &m3);
    sha256_ni_grp(k_ptr, 5U, &state0, &state1, m1, &m2, m0, &m0);
    sha256_ni_grp(k_ptr, 6U, &state0, &state1, m2, &m3, m1, &m1);
    sha256_ni_grp(k_ptr, 7U, &state0, &state1, m3, &m0, m2, &m2);
    sha256_ni_grp(k_ptr, 8U, &state0, &state1, m0, &m1, m3, &m3);
    sha256_ni_grp(k_ptr, 9U, &state0, &state1, m1, &m2, m0, &m0);
    sha256_ni_grp(k_ptr, 10U, &state0, &state1, m2, &m3, m1, &m1);
    sha256_ni_grp(k_ptr, 11U, &state0, &state1, m3, &m0, m2, &m2);
    sha256_ni_grp(k_ptr, 12U, &state0, &state1, m0, &m1, m3, &m3);

    /* Rounds 52..55 */
    msg = _mm_add_epi32(m1, _mm_load_si128(&k_ptr[13]));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    m2 = _mm_add_epi32(m2, _mm_alignr_epi8(m1, m0, 4));
    m2 = _mm_sha256msg2_epu32(m2, m1);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    /* Rounds 56..59 */
    msg = _mm_add_epi32(m2, _mm_load_si128(&k_ptr[14]));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    m3 = _mm_add_epi32(m3, _mm_alignr_epi8(m2, m1, 4));
    m3 = _mm_sha256msg2_epu32(m3, m2);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    /* Rounds 60..63 */
    msg = _mm_add_epi32(m3, _mm_load_si128(&k_ptr[15]));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    *s0 = _mm_add_epi32(state0, abef_save);
    *s1 = _mm_add_epi32(state1, cdgh_save);
}

[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_shani_compress_2x(__m128i s0a[restrict static 1], __m128i s1a[restrict static 1],
                         __m128i m0a, __m128i m1a, __m128i m2a, __m128i m3a,
                         __m128i s0b[restrict static 1], __m128i s1b[restrict static 1],
                         __m128i m0b, __m128i m1b, __m128i m2b, __m128i m3b)
{
    const __m128i *k_ptr = (const __m128i *)SHA256_K;
    __m128i st0a = *s0a;
    __m128i st1a = *s1a;
    __m128i st0b = *s0b;
    __m128i st1b = *s1b;

    sha256_ni_4r(&st0a, &st1a, _mm_add_epi32(m0a, _mm_load_si128(&k_ptr[0])));
    sha256_ni_4r(&st0b, &st1b, _mm_add_epi32(m0b, _mm_load_si128(&k_ptr[0])));

    sha256_ni_4r(&st0a, &st1a, _mm_add_epi32(m1a, _mm_load_si128(&k_ptr[1])));
    m0a = _mm_sha256msg1_epu32(m0a, m1a);
    sha256_ni_4r(&st0b, &st1b, _mm_add_epi32(m1b, _mm_load_si128(&k_ptr[1])));
    m0b = _mm_sha256msg1_epu32(m0b, m1b);

    sha256_ni_4r(&st0a, &st1a, _mm_add_epi32(m2a, _mm_load_si128(&k_ptr[2])));
    m1a = _mm_sha256msg1_epu32(m1a, m2a);
    sha256_ni_4r(&st0b, &st1b, _mm_add_epi32(m2b, _mm_load_si128(&k_ptr[2])));
    m1b = _mm_sha256msg1_epu32(m1b, m2b);

    sha256_ni_4r(&st0a, &st1a, _mm_add_epi32(m3a, _mm_load_si128(&k_ptr[3])));
    m0a = _mm_sha256msg2_epu32(_mm_add_epi32(m0a, _mm_alignr_epi8(m3a, m2a, 4)), m3a);
    m2a = _mm_sha256msg1_epu32(m2a, m3a);
    sha256_ni_4r(&st0b, &st1b, _mm_add_epi32(m3b, _mm_load_si128(&k_ptr[3])));
    m0b = _mm_sha256msg2_epu32(_mm_add_epi32(m0b, _mm_alignr_epi8(m3b, m2b, 4)), m3b);
    m2b = _mm_sha256msg1_epu32(m2b, m3b);

    sha256_ni_rounds_16_63_2x(k_ptr, &st0a, &st1a, m0a, m1a, m2a, m3a, &st0b, &st1b, m0b, m1b, m2b,
                              m3b);

    *s0a = _mm_add_epi32(st0a, *s0a);
    *s1a = _mm_add_epi32(st1a, *s1a);
    *s0b = _mm_add_epi32(st0b, *s0b);
    *s1b = _mm_add_epi32(st1b, *s1b);
}

alignas(16) static uint32_t g_s256_s1_k2_36[4];
alignas(16) static uint32_t g_s256_s1_k3_36[4];
alignas(16) static uint32_t g_s256_s1_k2_5c[4];
alignas(16) static uint32_t g_s256_s1_k3_5c[4];
alignas(16) static uint32_t g_s256_s1_msg1_36[4];
alignas(16) static uint32_t g_s256_s1_msg1_5c[4];
alignas(16) static uint32_t g_s256_s3_k2[4];
alignas(16) static uint32_t g_s256_s3_k3[4];

[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_shani_compress_2x_stage1(__m128i s0a[restrict static 1], __m128i s1a[restrict static 1],
                                __m128i m0a, __m128i m1a, __m128i s0b[restrict static 1],
                                __m128i s1b[restrict static 1], __m128i m0b, __m128i m1b)
{
    const __m128i *k_ptr = (const __m128i *)SHA256_K;
    const __m128i x36 = _mm_set1_epi32(0x36363636);
    const __m128i x5c = _mm_set1_epi32(0x5c5c5c5c);
    __m128i st0a = *s0a;
    __m128i st1a = *s1a;
    __m128i st0b = *s0b;
    __m128i st1b = *s1b;

    sha256_ni_4r(&st0a, &st1a, _mm_add_epi32(m0a, _mm_load_si128(&k_ptr[0])));
    sha256_ni_4r(&st0b, &st1b, _mm_add_epi32(m0b, _mm_load_si128(&k_ptr[0])));

    sha256_ni_4r(&st0a, &st1a, _mm_add_epi32(m1a, _mm_load_si128(&k_ptr[1])));
    m0a = _mm_sha256msg1_epu32(m0a, m1a);
    sha256_ni_4r(&st0b, &st1b, _mm_add_epi32(m1b, _mm_load_si128(&k_ptr[1])));
    m0b = _mm_sha256msg1_epu32(m0b, m1b);

    sha256_ni_4r(&st0a, &st1a, _mm_load_si128((const __m128i *)g_s256_s1_k2_36));
    m1a = _mm_sha256msg1_epu32(m1a, x36);
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128((const __m128i *)g_s256_s1_k2_5c));
    m1b = _mm_sha256msg1_epu32(m1b, x5c);

    sha256_ni_4r(&st0a, &st1a, _mm_load_si128((const __m128i *)g_s256_s1_k3_36));
    m0a = _mm_sha256msg2_epu32(_mm_add_epi32(m0a, x36), x36);
    __m128i m2a = _mm_load_si128((const __m128i *)g_s256_s1_msg1_36);
    __m128i m3a = x36;
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128((const __m128i *)g_s256_s1_k3_5c));
    m0b = _mm_sha256msg2_epu32(_mm_add_epi32(m0b, x5c), x5c);
    __m128i m2b = _mm_load_si128((const __m128i *)g_s256_s1_msg1_5c);
    __m128i m3b = x5c;

    sha256_ni_rounds_16_63_2x(k_ptr, &st0a, &st1a, m0a, m1a, m2a, m3a, &st0b, &st1b, m0b, m1b, m2b,
                              m3b);

    *s0a = _mm_add_epi32(st0a, *s0a);
    *s1a = _mm_add_epi32(st1a, *s1a);
    *s0b = _mm_add_epi32(st0b, *s0b);
    *s1b = _mm_add_epi32(st1b, *s1b);
}

[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_shani_compress_2x_stage3(__m128i s0a[restrict static 1], __m128i s1a[restrict static 1],
                                __m128i m0a, __m128i m1a, __m128i s0b[restrict static 1],
                                __m128i s1b[restrict static 1], __m128i m0b, __m128i m1b)
{
    const __m128i *k_ptr = (const __m128i *)SHA256_K;
    const __m128i out_pad2 = _mm_set_epi32(0, 0, 0, (int)0x80000000U);
    const __m128i out_pad3 = _mm_set_epi32(768, 0, 0, 0);
    __m128i st0a = *s0a;
    __m128i st1a = *s1a;
    __m128i st0b = *s0b;
    __m128i st1b = *s1b;

    sha256_ni_4r(&st0a, &st1a, _mm_add_epi32(m0a, _mm_load_si128(&k_ptr[0])));
    sha256_ni_4r(&st0b, &st1b, _mm_add_epi32(m0b, _mm_load_si128(&k_ptr[0])));

    sha256_ni_4r(&st0a, &st1a, _mm_add_epi32(m1a, _mm_load_si128(&k_ptr[1])));
    m0a = _mm_sha256msg1_epu32(m0a, m1a);
    sha256_ni_4r(&st0b, &st1b, _mm_add_epi32(m1b, _mm_load_si128(&k_ptr[1])));
    m0b = _mm_sha256msg1_epu32(m0b, m1b);

    sha256_ni_4r(&st0a, &st1a, _mm_load_si128((const __m128i *)g_s256_s3_k2));
    m1a = _mm_sha256msg1_epu32(m1a, out_pad2);
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128((const __m128i *)g_s256_s3_k2));
    m1b = _mm_sha256msg1_epu32(m1b, out_pad2);

    sha256_ni_4r(&st0a, &st1a, _mm_load_si128((const __m128i *)g_s256_s3_k3));
    m0a = _mm_sha256msg2_epu32(m0a, out_pad3);
    __m128i m2a = out_pad2;
    __m128i m3a = out_pad3;
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128((const __m128i *)g_s256_s3_k3));
    m0b = _mm_sha256msg2_epu32(m0b, out_pad3);
    __m128i m2b = out_pad2;
    __m128i m3b = out_pad3;

    sha256_ni_rounds_16_63_2x(k_ptr, &st0a, &st1a, m0a, m1a, m2a, m3a, &st0b, &st1b, m0b, m1b, m2b,
                              m3b);

    *s0a = _mm_add_epi32(st0a, *s0a);
    *s1a = _mm_add_epi32(st1a, *s1a);
    *s0b = _mm_add_epi32(st0b, *s0b);
    *s1b = _mm_add_epi32(st1b, *s1b);
}

[[gnu::always_inline, gnu::target("sha,sse4.1,ssse3")]] static inline void
sha256_shani_compress_2x_precomp(__m128i s0a[restrict static 1], __m128i s1a[restrict static 1],
                                 __m128i s0b[restrict static 1], __m128i s1b[restrict static 1],
                                 const __m128i wk_pairs[restrict static 32])
{
    __m128i st0a = *s0a;
    __m128i st1a = *s1a;
    __m128i st0b = *s0b;
    __m128i st1b = *s1b;

    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(0) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(0) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(1) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(1) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(2) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(2) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(3) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(3) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(4) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(4) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(5) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(5) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(6) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(6) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(7) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(7) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(8) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(8) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(9) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(9) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(10) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(10) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(11) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(11) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(12) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(12) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(13) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(13) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(14) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(14) * 2U) + 1U]));
    sha256_ni_4r(&st0a, &st1a, _mm_load_si128(&wk_pairs[(size_t)(15) * 2U]));
    sha256_ni_4r(&st0b, &st1b, _mm_load_si128(&wk_pairs[((size_t)(15) * 2U) + 1U]));

    *s0a = _mm_add_epi32(st0a, *s0a);
    *s1a = _mm_add_epi32(st1a, *s1a);
    *s0b = _mm_add_epi32(st0b, *s0b);
    *s1b = _mm_add_epi32(st1b, *s1b);
}

[[gnu::target("sha,sse4.1,ssse3")]] static void
sha256_compress_shani_blocks(uint32_t h[restrict static 8], const uint8_t *restrict data,
                             size_t nblocks)
{
    const __m128i shuf = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);

    __m128i tmp = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)&h[0]), 0x1B);
    __m128i st1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)&h[4]), 0x1B);
    __m128i s0 = _mm_unpackhi_epi64(st1, tmp);
    __m128i s1 = _mm_unpacklo_epi64(st1, tmp);

    for (size_t i = 0; i < nblocks; ++i) {
        const uint8_t *blk = data + (i * 64U);
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 0)), shuf);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 16)), shuf);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 32)), shuf);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 48)), shuf);
        sha256_shani_compress_vecs(&s0, &s1, m0, m1, m2, m3);
    }

    tmp = _mm_shuffle_epi32(_mm_unpackhi_epi64(s1, s0), 0x1B);
    st1 = _mm_shuffle_epi32(_mm_unpacklo_epi64(s1, s0), 0x1B);
    _mm_storeu_si128((__m128i *)&h[0], tmp);
    _mm_storeu_si128((__m128i *)&h[4], st1);
}

[[gnu::target("sha,sse4.1,ssse3")]] static void kdf_sha256_shani(const uint8_t *data, size_t len,
                                                                 uint8_t digest[restrict static 32])
{
    const __m128i shuf = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
    __m128i s0 = _mm_set_epi32(0x6a09e667, (int)0xbb67ae85U, 0x510e527f, (int)0x9b05688cU);
    __m128i s1 = _mm_set_epi32(0x3c6ef372, (int)0xa54ff53aU, 0x1f83d9ab, 0x5be0cd19);

    uint64_t total_bits = (uint64_t)len * 8ULL;
    while (len >= 64U) {
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 0)), shuf);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 16)), shuf);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 32)), shuf);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 48)), shuf);
        sha256_shani_compress_vecs(&s0, &s1, m0, m1, m2, m3);
        data += 64U;
        len -= 64U;
    }

    uint8_t tail[64] = {};
    if (len > 0) {
        memcpy(tail, data, len);
    }
    tail[len] = 0x80U;
    if (len >= 56U) {
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(tail + 0)), shuf);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(tail + 16)), shuf);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(tail + 32)), shuf);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(tail + 48)), shuf);
        sha256_shani_compress_vecs(&s0, &s1, m0, m1, m2, m3);
        memset(tail, 0, 56U);
    }
    store_be64(tail + 56U, total_bits);
    {
        __m128i m0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(tail + 0)), shuf);
        __m128i m1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(tail + 16)), shuf);
        __m128i m2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(tail + 32)), shuf);
        __m128i m3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(tail + 48)), shuf);
        sha256_shani_compress_vecs(&s0, &s1, m0, m1, m2, m3);
    }

    __m128i out0 = _mm_shuffle_epi8(_mm_shuffle_epi32(_mm_unpackhi_epi64(s1, s0), 0x1B), shuf);
    __m128i out1 = _mm_shuffle_epi8(_mm_shuffle_epi32(_mm_unpacklo_epi64(s1, s0), 0x1B), shuf);
    _mm_storeu_si128((__m128i *)(digest + 0), out0);
    _mm_storeu_si128((__m128i *)(digest + 16), out1);
}
#endif

static inline void sha256_compress(uint32_t h[restrict static 8],
                                   const uint8_t block[restrict static 64])
{
#if defined(__x86_64__)
    if (__builtin_expect(cpu_has_shani(), 1)) {
        sha256_compress_shani_blocks(h, block, 1);
        return;
    }
#endif
    sha256_compress_scalar(h, block);
}

static void sha256_init(struct Sha256Ctx ctx[restrict static 1])
{
    memcpy(ctx->h, SHA256_IV, sizeof(SHA256_IV));
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

static void sha256_update(struct Sha256Ctx ctx[restrict static 1], const uint8_t *data, size_t len)
{
    ctx->total_len += len;
    if (ctx->buf_len > 0) {
        size_t take = 64U - ctx->buf_len;
        if (len < take) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        sha256_compress(ctx->h, ctx->buf);
        data += take;
        len -= take;
        ctx->buf_len = 0;
    }
    if (len >= 64U) {
        size_t nblocks = len >> 6;
#if defined(__x86_64__)
        if (__builtin_expect(cpu_has_shani(), 1)) {
            sha256_compress_shani_blocks(ctx->h, data, nblocks);
        } else
#endif
        {
            for (size_t i = 0; i < nblocks; ++i) {
                sha256_compress_scalar(ctx->h, data + (i * 64U));
            }
        }
        data += nblocks * 64U;
        len &= 63U;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static void sha256_final(struct Sha256Ctx ctx[restrict static 1],
                         uint8_t digest[restrict static 32])
{
    uint64_t bit_len = ctx->total_len * 8ULL;
    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buf + ctx->buf_len, 0, 64U - ctx->buf_len);
        sha256_compress(ctx->h, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56U - ctx->buf_len);
    store_be64(ctx->buf + 56U, bit_len);
    sha256_compress(ctx->h, ctx->buf);

    for (size_t i = 0; i < 8; ++i) {
        store_be32(digest + (i * 4U), ctx->h[i]);
    }
    memset_explicit(ctx, 0, sizeof(*ctx));
}

void kdf_sha256(const uint8_t *data, size_t len, uint8_t digest[restrict static 32])
{
#if defined(__x86_64__)
    if (__builtin_expect(cpu_has_shani(), 1)) {
        kdf_sha256_shani(data, len, digest);
        return;
    }
#endif
    struct Sha256Ctx ctx;
    sha256_init(&ctx);
    if (len > 0) {
        sha256_update(&ctx, data, len);
    }
    sha256_final(&ctx, digest);
}

/* ============================================================================
 * FIPS 180-4 SHA-384 (8-Round Unrolled Rolling Message Schedule)
 * ============================================================================ */

static constexpr uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static constexpr uint64_t SHA384_IV[8] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
};

struct Sha384Ctx {
    uint64_t h[8];
    uint8_t buf[128];
    uint64_t total_len;
    size_t buf_len;
};

[[gnu::always_inline]] static inline void sha512_rnd(uint64_t a, uint64_t b, uint64_t c,
                                                     uint64_t *d, uint64_t e, uint64_t f,
                                                     uint64_t g, uint64_t *h, uint64_t k,
                                                     uint64_t wv)
{
    uint64_t dh = (*d + *h) + (k + wv);
    uint64_t s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
    uint64_t ch = g ^ (e & (f ^ g));
    uint64_t d_new = (dh + ch) + s1;
    uint64_t t1 = d_new - *d;
    *d = d_new;
    uint64_t s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
    uint64_t mj = (a & b) | (c & (a | b));
    *h = (t1 + mj) + s0;
}

[[gnu::always_inline]] static inline uint64_t sha512_w_up(uint64_t w[restrict static 16],
                                                          size_t idx)
{
    uint64_t w1 = w[(idx + 1U) & 15U];
    uint64_t w14 = w[(idx + 14U) & 15U];
    w[idx] += (rotr64(w1, 1) ^ rotr64(w1, 8) ^ (w1 >> 7)) + w[(idx + 9U) & 15U] +
              (rotr64(w14, 19) ^ rotr64(w14, 61) ^ (w14 >> 6));
    return w[idx];
}

static void sha384_compress_words(uint64_t h[restrict static 8],
                                  const uint64_t in_w[restrict static 16])
{
    uint64_t w[16];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = in_w[i];
    }

    uint64_t a = h[0];
    uint64_t b = h[1];
    uint64_t c = h[2];
    uint64_t d = h[3];
    uint64_t e = h[4];
    uint64_t f = h[5];
    uint64_t g = h[6];
    uint64_t hh = h[7];

    sha512_rnd(a, b, c, &d, e, f, g, &hh, SHA512_K[0], w[0]);
    sha512_rnd(hh, a, b, &c, d, e, f, &g, SHA512_K[1], w[1]);
    sha512_rnd(g, hh, a, &b, c, d, e, &f, SHA512_K[2], w[2]);
    sha512_rnd(f, g, hh, &a, b, c, d, &e, SHA512_K[3], w[3]);
    sha512_rnd(e, f, g, &hh, a, b, c, &d, SHA512_K[4], w[4]);
    sha512_rnd(d, e, f, &g, hh, a, b, &c, SHA512_K[5], w[5]);
    sha512_rnd(c, d, e, &f, g, hh, a, &b, SHA512_K[6], w[6]);
    sha512_rnd(b, c, d, &e, f, g, hh, &a, SHA512_K[7], w[7]);

    sha512_rnd(a, b, c, &d, e, f, g, &hh, SHA512_K[8], w[8]);
    sha512_rnd(hh, a, b, &c, d, e, f, &g, SHA512_K[9], w[9]);
    sha512_rnd(g, hh, a, &b, c, d, e, &f, SHA512_K[10], w[10]);
    sha512_rnd(f, g, hh, &a, b, c, d, &e, SHA512_K[11], w[11]);
    sha512_rnd(e, f, g, &hh, a, b, c, &d, SHA512_K[12], w[12]);
    sha512_rnd(d, e, f, &g, hh, a, b, &c, SHA512_K[13], w[13]);
    sha512_rnd(c, d, e, &f, g, hh, a, &b, SHA512_K[14], w[14]);
    sha512_rnd(b, c, d, &e, f, g, hh, &a, SHA512_K[15], w[15]);

    for (size_t r = 16; r < 80; r += 16) {
        sha512_rnd(a, b, c, &d, e, f, g, &hh, SHA512_K[r + 0], sha512_w_up(w, 0U));
        sha512_rnd(hh, a, b, &c, d, e, f, &g, SHA512_K[r + 1], sha512_w_up(w, 1U));
        sha512_rnd(g, hh, a, &b, c, d, e, &f, SHA512_K[r + 2], sha512_w_up(w, 2U));
        sha512_rnd(f, g, hh, &a, b, c, d, &e, SHA512_K[r + 3], sha512_w_up(w, 3U));
        sha512_rnd(e, f, g, &hh, a, b, c, &d, SHA512_K[r + 4], sha512_w_up(w, 4U));
        sha512_rnd(d, e, f, &g, hh, a, b, &c, SHA512_K[r + 5], sha512_w_up(w, 5U));
        sha512_rnd(c, d, e, &f, g, hh, a, &b, SHA512_K[r + 6], sha512_w_up(w, 6U));
        sha512_rnd(b, c, d, &e, f, g, hh, &a, SHA512_K[r + 7], sha512_w_up(w, 7U));

        sha512_rnd(a, b, c, &d, e, f, g, &hh, SHA512_K[r + 8], sha512_w_up(w, 8U));
        sha512_rnd(hh, a, b, &c, d, e, f, &g, SHA512_K[r + 9], sha512_w_up(w, 9U));
        sha512_rnd(g, hh, a, &b, c, d, e, &f, SHA512_K[r + 10], sha512_w_up(w, 10U));
        sha512_rnd(f, g, hh, &a, b, c, d, &e, SHA512_K[r + 11], sha512_w_up(w, 11U));
        sha512_rnd(e, f, g, &hh, a, b, c, &d, SHA512_K[r + 12], sha512_w_up(w, 12U));
        sha512_rnd(d, e, f, &g, hh, a, b, &c, SHA512_K[r + 13], sha512_w_up(w, 13U));
        sha512_rnd(c, d, e, &f, g, hh, a, &b, SHA512_K[r + 14], sha512_w_up(w, 14U));
        sha512_rnd(b, c, d, &e, f, g, hh, &a, SHA512_K[r + 15], sha512_w_up(w, 15U));
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

static void sha384_compress(uint64_t h[restrict static 8], const uint8_t block[restrict static 128])
{
    uint64_t w[16];
    for (size_t i = 0; i < 16; ++i) {
        w[i] = load_be64(block + (i * 8U));
    }
    sha384_compress_words(h, w);
}

static void sha384_init(struct Sha384Ctx ctx[restrict static 1])
{
    memcpy(ctx->h, SHA384_IV, sizeof(SHA384_IV));
    ctx->total_len = 0;
    ctx->buf_len = 0;
}

static void sha384_update(struct Sha384Ctx ctx[restrict static 1], const uint8_t *data, size_t len)
{
    ctx->total_len += len;
    if (ctx->buf_len > 0) {
        size_t take = 128U - ctx->buf_len;
        if (len < take) {
            memcpy(ctx->buf + ctx->buf_len, data, len);
            ctx->buf_len += len;
            return;
        }
        memcpy(ctx->buf + ctx->buf_len, data, take);
        sha384_compress(ctx->h, ctx->buf);
        data += take;
        len -= take;
        ctx->buf_len = 0;
    }
    while (len >= 128U) {
        sha384_compress(ctx->h, data);
        data += 128U;
        len -= 128U;
    }
    if (len > 0) {
        memcpy(ctx->buf, data, len);
        ctx->buf_len = len;
    }
}

static void sha384_final(struct Sha384Ctx ctx[restrict static 1],
                         uint8_t digest[restrict static 48])
{
    uint64_t bit_len_lo = ctx->total_len << 3;
    uint64_t bit_len_hi = ctx->total_len >> 61;
    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 112U) {
        memset(ctx->buf + ctx->buf_len, 0, 128U - ctx->buf_len);
        sha384_compress(ctx->h, ctx->buf);
        ctx->buf_len = 0;
    }
    memset(ctx->buf + ctx->buf_len, 0, 112U - ctx->buf_len);
    store_be64(ctx->buf + 112U, bit_len_hi);
    store_be64(ctx->buf + 120U, bit_len_lo);
    sha384_compress(ctx->h, ctx->buf);

    for (size_t i = 0; i < 6; ++i) {
        store_be64(digest + (i * 8U), ctx->h[i]);
    }
    memset_explicit(ctx, 0, sizeof(*ctx));
}

void kdf_sha384(const uint8_t *data, size_t len, uint8_t digest[restrict static 48])
{
    struct Sha384Ctx ctx;
    sha384_init(&ctx);
    if (len > 0) {
        sha384_update(&ctx, data, len);
    }
    sha384_final(&ctx, digest);
}

/* ============================================================================
 * HMAC & RFC 8446 Section 7.1 HKDF-Expand-Label
 * ============================================================================ */

#if defined(__x86_64__)
[[gnu::target("sha,sse4.1,ssse3")]] static void
hmac_sha256_short_shani(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                        uint8_t out[restrict static 32])
{
    uint8_t kpad[64] = {};
    if (key_len > 64U) {
        kdf_sha256_shani(key, key_len, kpad);
    } else if (key_len > 0) {
        memcpy(kpad, key, key_len);
    }

    const __m128i shuf = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
    const __m128i x36 = _mm_set1_epi32(0x36363636);
    const __m128i x5c = _mm_set1_epi32(0x5c5c5c5c);

    __m128i is0 = _mm_set_epi32(0x6a09e667, (int)0xbb67ae85U, 0x510e527f, (int)0x9b05688cU);
    __m128i is1 = _mm_set_epi32(0x3c6ef372, (int)0xa54ff53aU, 0x1f83d9ab, 0x5be0cd19);
    __m128i os0 = is0;
    __m128i os1 = is1;

    if (__builtin_expect(key_len <= 32U || key_len > 64U, 1)) {
        const __m128i k0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(kpad + 0)), shuf);
        const __m128i k1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(kpad + 16)), shuf);
        sha256_shani_compress_2x_stage1(&is0, &is1, _mm_xor_si128(k0, x36), _mm_xor_si128(k1, x36),
                                        &os0, &os1, _mm_xor_si128(k0, x5c), _mm_xor_si128(k1, x5c));
    } else {
        const __m128i k0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(kpad + 0)), shuf);
        const __m128i k1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(kpad + 16)), shuf);
        const __m128i k2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(kpad + 32)), shuf);
        const __m128i k3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(kpad + 48)), shuf);
        sha256_shani_compress_2x(&is0, &is1, _mm_xor_si128(k0, x36), _mm_xor_si128(k1, x36),
                                 _mm_xor_si128(k2, x36), _mm_xor_si128(k3, x36), &os0, &os1,
                                 _mm_xor_si128(k0, x5c), _mm_xor_si128(k1, x5c),
                                 _mm_xor_si128(k2, x5c), _mm_xor_si128(k3, x5c));
    }

    uint8_t blk[64] = {};
    if (msg_len > 0) {
        memcpy(blk, msg, msg_len);
    }
    blk[msg_len] = 0x80U;
    store_be64(blk + 56U, (64ULL + (uint64_t)msg_len) * 8ULL);
    sha256_shani_compress_vecs(
        &is0, &is1, _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 0)), shuf),
        _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 16)), shuf),
        _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 32)), shuf),
        _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(blk + 48)), shuf));

    __m128i om0 = _mm_shuffle_epi32(_mm_unpackhi_epi64(is1, is0), 0x1B);
    __m128i om1 = _mm_shuffle_epi32(_mm_unpacklo_epi64(is1, is0), 0x1B);
    __m128i om2 = _mm_set_epi32(0, 0, 0, (int)0x80000000U);
    __m128i om3 = _mm_set_epi32(768, 0, 0, 0);
    sha256_shani_compress_vecs(&os0, &os1, om0, om1, om2, om3);

    __m128i out0 = _mm_shuffle_epi8(_mm_shuffle_epi32(_mm_unpackhi_epi64(os1, os0), 0x1B), shuf);
    __m128i out1 = _mm_shuffle_epi8(_mm_shuffle_epi32(_mm_unpacklo_epi64(os1, os0), 0x1B), shuf);
    _mm_storeu_si128((__m128i *)(out + 0), out0);
    _mm_storeu_si128((__m128i *)(out + 16), out1);
    memset_explicit(kpad, 0, sizeof(kpad));
    memset_explicit(blk, 0, sizeof(blk));
}
#endif

void kdf_hmac(enum Tls13HashAlg alg, const uint8_t *key, size_t key_len, const uint8_t *msg,
              size_t msg_len, uint8_t out[restrict static 48])
{
#if defined(__x86_64__)
    if (alg != TLS13_HASH_SHA384 && msg_len <= 55U && __builtin_expect(cpu_has_shani(), 1)) {
        hmac_sha256_short_shani(key, key_len, msg, msg_len, out);
        return;
    }
#endif

    uint64_t kpad64[16] = {};
    uint8_t *kpad = (uint8_t *)kpad64;
    size_t block_size = (alg == TLS13_HASH_SHA384) ? 128U : 64U;

    if (key_len > block_size) {
        if (alg == TLS13_HASH_SHA384) {
            kdf_sha384(key, key_len, kpad);
        } else {
            kdf_sha256(key, key_len, kpad);
        }
    } else if (key_len > 0) {
        memcpy(kpad, key, key_len);
    }

    uint64_t ipad64[16];
    uint64_t opad64[16];
    size_t words = block_size >> 3;
    for (size_t i = 0; i < words; ++i) {
        ipad64[i] = kpad64[i] ^ 0x3636363636363636ULL;
        opad64[i] = kpad64[i] ^ 0x5c5c5c5c5c5c5c5cULL;
    }

    if (alg == TLS13_HASH_SHA384) {
        uint64_t ih[8];
        memcpy(ih, SHA384_IV, sizeof(SHA384_IV));
        sha384_compress(ih, (const uint8_t *)ipad64);

        if (msg_len <= 111U) {
            uint8_t blk[128] = {};
            if (msg_len > 0) {
                memcpy(blk, msg, msg_len);
            }
            blk[msg_len] = 0x80U;
            store_be64(blk + 120U, (128ULL + (uint64_t)msg_len) * 8ULL);
            sha384_compress(ih, blk);
            memset_explicit(blk, 0, sizeof(blk));
        } else {
            struct Sha384Ctx ictx;
            memcpy(ictx.h, ih, sizeof(ih));
            ictx.total_len = 128U;
            ictx.buf_len = 0;
            sha384_update(&ictx, msg, msg_len);
            uint8_t tmp[48];
            sha384_final(&ictx, tmp);
            for (size_t i = 0; i < 6; ++i) {
                ih[i] = load_be64(tmp + (i * 8U));
            }
            memset_explicit(tmp, 0, sizeof(tmp));
        }

        uint64_t oh[8];
        memcpy(oh, SHA384_IV, sizeof(SHA384_IV));
        sha384_compress(oh, (const uint8_t *)opad64);
        uint64_t ow[16] = {ih[0], ih[1],  ih[2], ih[3], ih[4], ih[5], 0x8000000000000000ULL,
                           0,     0,      0,     0,     0,     0,     0,
                           0,     1408ULL};
        sha384_compress_words(oh, ow);
        for (size_t i = 0; i < 6; ++i) {
            store_be64(out + (i * 8U), oh[i]);
        }
        memset_explicit(ih, 0, sizeof(ih));
        memset_explicit(oh, 0, sizeof(oh));
        memset_explicit(ow, 0, sizeof(ow));
    } else {
        struct Sha256Ctx ictx;
        sha256_init(&ictx);
        sha256_compress(ictx.h, (const uint8_t *)ipad64);
        ictx.total_len = 64U;
        if (msg_len > 0) {
            sha256_update(&ictx, msg, msg_len);
        }
        uint8_t inner_hash[32];
        sha256_final(&ictx, inner_hash);

        struct Sha256Ctx octx;
        sha256_init(&octx);
        sha256_compress(octx.h, (const uint8_t *)opad64);
        octx.total_len = 64U;
        sha256_update(&octx, inner_hash, 32U);
        sha256_final(&octx, out);
        memset_explicit(inner_hash, 0, sizeof(inner_hash));
    }

    memset_explicit(kpad64, 0, sizeof(kpad64));
    memset_explicit(ipad64, 0, sizeof(ipad64));
    memset_explicit(opad64, 0, sizeof(opad64));
}

int kdf_tls13_hkdf_expand_label(enum Tls13HashAlg alg, const uint8_t *secret, size_t secret_len,
                                const char *label, const uint8_t *context, size_t context_len,
                                size_t out_len, uint8_t *restrict out)
{
    size_t hash_len = (alg == TLS13_HASH_SHA384) ? 48U : 32U;
    if (secret == nullptr || secret_len == 0 || label == nullptr || out_len == 0 ||
        out_len > hash_len || context_len > 255U) {
        return -EINVAL;
    }

    size_t label_len = strlen(label);
    size_t full_label_len = 6U + label_len; /* "tls13 " + label */
    if (full_label_len > 255U) {
        return -EINVAL;
    }

    uint8_t info[2 + 1 + 255 + 1 + 255 + 1];
    size_t pos = 0;
    info[pos++] = (uint8_t)(out_len >> 8);
    info[pos++] = (uint8_t)(out_len & 0xFFU);
    info[pos++] = (uint8_t)full_label_len;
    static constexpr uint8_t tls13_prefix[6] = {'t', 'l', 's', '1', '3', ' '};
    memcpy(info + pos, tls13_prefix, sizeof(tls13_prefix));
    pos += sizeof(tls13_prefix);
    /* NOLINTNEXTLINE(bugprone-not-null-terminated-result) — length-prefixed TLS 1.3 HkdfLabel */
    memcpy(info + pos, label, label_len);
    pos += label_len;
    info[pos++] = (uint8_t)context_len;
    if (context_len > 0 && context != nullptr) {
        memcpy(info + pos, context, context_len);
        pos += context_len;
    }
    info[pos++] = 0x01U;

    uint8_t okm[48];
    kdf_hmac(alg, secret, secret_len, info, pos, okm);
    memcpy(out, okm, out_len);

    memset_explicit(okm, 0, sizeof(okm));
    memset_explicit(info, 0, pos);
    return 0;
}

/* ============================================================================
 * NSS Key Log Line Parser (Fast 1-Byte Prefix Reject + SSSE3 / 256B LUT Hex)
 * ============================================================================ */

static constexpr uint8_t HEX_LUT[256] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
};

#if defined(__x86_64__)
[[gnu::always_inline, gnu::target("ssse3")]] static inline bool
decode_hex16_ssse3(const char *restrict s, uint8_t out[restrict static 16])
{
    const __m128i v0 = _mm_loadu_si128((const __m128i *)(s + 0));
    const __m128i v1 = _mm_loadu_si128((const __m128i *)(s + 16));

    const __m128i dig_bias = _mm_set1_epi8(0x50);
    const __m128i dig_lim = _mm_set1_epi8((char)(int8_t)-118);
    const __m128i let_bias = _mm_set1_epi8(0x1F);
    const __m128i let_lim = _mm_set1_epi8((char)(int8_t)-122);
    const __m128i bit20 = _mm_set1_epi8(0x20);
    const __m128i mask0f = _mm_set1_epi8(0x0F);
    const __m128i nine = _mm_set1_epi8(9);
    const __m128i mul = _mm_set1_epi16(0x0110);

    const __m128i d0 = _mm_cmpgt_epi8(dig_lim, _mm_add_epi8(v0, dig_bias));
    const __m128i l0 = _mm_cmpgt_epi8(let_lim, _mm_add_epi8(_mm_or_si128(v0, bit20), let_bias));

    const __m128i d1 = _mm_cmpgt_epi8(dig_lim, _mm_add_epi8(v1, dig_bias));
    const __m128i l1 = _mm_cmpgt_epi8(let_lim, _mm_add_epi8(_mm_or_si128(v1, bit20), let_bias));

    const __m128i valid = _mm_and_si128(_mm_or_si128(d0, l0), _mm_or_si128(d1, l1));
    if (__builtin_expect(_mm_movemask_epi8(valid) != 0xFFFF, 0)) {
        return false;
    }

    const __m128i n0 = _mm_add_epi8(_mm_and_si128(v0, mask0f), _mm_and_si128(l0, nine));
    const __m128i n1 = _mm_add_epi8(_mm_and_si128(v1, mask0f), _mm_and_si128(l1, nine));
    const __m128i b0 = _mm_maddubs_epi16(n0, mul);
    const __m128i b1 = _mm_maddubs_epi16(n1, mul);
    _mm_storeu_si128((__m128i *)out, _mm_packus_epi16(b0, b1));
    return true;
}

[[gnu::target("ssse3")]] static size_t parse_secret_hex_ssse3(const char *restrict p, size_t rem,
                                                              uint8_t dst[restrict static 48])
{
    if (rem < 64U) {
        return 0;
    }
    if (!decode_hex16_ssse3(p, dst) || !decode_hex16_ssse3(p + 32, dst + 16)) {
        return 0;
    }
    if (rem >= 66U && ((HEX_LUT[(uint8_t)p[64]] | HEX_LUT[(uint8_t)p[65]]) & 0xF0U) == 0U) {
        if (rem >= 96U && decode_hex16_ssse3(p + 64, dst + 32)) {
            return 48U;
        }
        return 0;
    }
    return 32U;
}

[[gnu::target("avx2")]] static size_t parse_secret_hex_avx2(const char *restrict p, size_t rem,
                                                            uint8_t dst[restrict static 48])
{
    if (rem < 64U) {
        return 0;
    }

    const __m256i v0 = _mm256_loadu_si256((const __m256i *)(p + 0));
    const __m256i v1 = _mm256_loadu_si256((const __m256i *)(p + 32));

    const __m256i dig_bias = _mm256_set1_epi8(0x50);
    const __m256i dig_lim = _mm256_set1_epi8((char)(int8_t)-118);
    const __m256i let_bias = _mm256_set1_epi8(0x1F);
    const __m256i let_lim = _mm256_set1_epi8((char)(int8_t)-122);
    const __m256i bit20 = _mm256_set1_epi8(0x20);
    const __m256i mask0f = _mm256_set1_epi8(0x0F);
    const __m256i nine = _mm256_set1_epi8(9);
    const __m256i mul = _mm256_set1_epi16(0x0110);

    const __m256i d0 = _mm256_cmpgt_epi8(dig_lim, _mm256_add_epi8(v0, dig_bias));
    const __m256i l0 =
        _mm256_cmpgt_epi8(let_lim, _mm256_add_epi8(_mm256_or_si256(v0, bit20), let_bias));

    const __m256i d1 = _mm256_cmpgt_epi8(dig_lim, _mm256_add_epi8(v1, dig_bias));
    const __m256i l1 =
        _mm256_cmpgt_epi8(let_lim, _mm256_add_epi8(_mm256_or_si256(v1, bit20), let_bias));

    const __m256i valid = _mm256_and_si256(_mm256_or_si256(d0, l0), _mm256_or_si256(d1, l1));
    if (__builtin_expect((uint32_t)_mm256_movemask_epi8(valid) != 0xFFFFFFFFU, 0)) {
        return 0;
    }

    const __m256i n0 = _mm256_add_epi8(_mm256_and_si256(v0, mask0f), _mm256_and_si256(l0, nine));
    const __m256i n1 = _mm256_add_epi8(_mm256_and_si256(v1, mask0f), _mm256_and_si256(l1, nine));
    const __m256i b0 = _mm256_maddubs_epi16(n0, mul);
    const __m256i b1 = _mm256_maddubs_epi16(n1, mul);
    const __m256i packed = _mm256_permute4x64_epi64(_mm256_packus_epi16(b0, b1), 0xD8);
    _mm256_storeu_si256((__m256i *)dst, packed);

    if (rem >= 66U && ((HEX_LUT[(uint8_t)p[64]] | HEX_LUT[(uint8_t)p[65]]) & 0xF0U) == 0U) {
        if (rem < 96U) {
            return 0;
        }
        const __m256i v2 = _mm256_loadu_si256((const __m256i *)(p + 64));
        const __m256i d2 = _mm256_cmpgt_epi8(dig_lim, _mm256_add_epi8(v2, dig_bias));
        const __m256i l2 =
            _mm256_cmpgt_epi8(let_lim, _mm256_add_epi8(_mm256_or_si256(v2, bit20), let_bias));
        if (__builtin_expect((uint32_t)_mm256_movemask_epi8(_mm256_or_si256(d2, l2)) != 0xFFFFFFFFU,
                             0)) {
            return 0;
        }
        const __m256i n2 =
            _mm256_add_epi8(_mm256_and_si256(v2, mask0f), _mm256_and_si256(l2, nine));
        const __m256i b2 = _mm256_maddubs_epi16(n2, mul);
        const __m128i lo = _mm256_castsi256_si128(b2);
        const __m128i hi = _mm256_extracti128_si256(b2, 1);
        _mm_storeu_si128((__m128i *)(dst + 32), _mm_packus_epi16(lo, hi));
        return 48U;
    }
    return 32U;
}
#endif

static size_t parse_secret_hex_scalar(const char *restrict p, size_t rem,
                                      uint8_t dst[restrict static 48])
{
    if (rem < 64U) {
        return 0;
    }
    uint8_t bad = 0;
    for (size_t i = 0; i < 32U; ++i) {
        uint8_t hi = HEX_LUT[(uint8_t)p[i * 2U]];
        uint8_t lo = HEX_LUT[(uint8_t)p[(i * 2U) + 1U]];
        bad |= (uint8_t)(hi | lo);
        dst[i] = (uint8_t)((hi << 4) | lo);
    }
    if ((bad & 0xF0U) != 0U) {
        return 0;
    }
    if (rem >= 66U && ((HEX_LUT[(uint8_t)p[64]] | HEX_LUT[(uint8_t)p[65]]) & 0xF0U) == 0U) {
        if (rem < 96U) {
            return 0;
        }
        for (size_t i = 32U; i < 48U; ++i) {
            uint8_t hi = HEX_LUT[(uint8_t)p[i * 2U]];
            uint8_t lo = HEX_LUT[(uint8_t)p[(i * 2U) + 1U]];
            bad |= (uint8_t)(hi | lo);
            dst[i] = (uint8_t)((hi << 4) | lo);
        }
        return (bad & 0xF0U) == 0U ? 48U : 0U;
    }
    return 32U;
}

void kdf_parse_nss_keylog_line(const char *line, size_t len,
                               struct Tls13AppSecrets secrets[restrict static 1])
{
    TracyCZoneN(zone, "kdf_parse_nss_keylog_line", true);
    static constexpr char client_prefix[] = "CLIENT_TRAFFIC_SECRET_0 ";
    static constexpr char server_prefix[] = "SERVER_TRAFFIC_SECRET_0 ";
    constexpr size_t prefix_len = sizeof(client_prefix) - 1U;
    static_assert(sizeof(client_prefix) == sizeof(server_prefix));

    if (line == nullptr || len <= prefix_len + 65U || line[7] != 'T') {
        TracyCZoneEnd(zone);
        return;
    }

    bool is_client = false;
    if (line[0] == 'C') {
        if (memcmp(line, client_prefix, prefix_len) != 0) {
            TracyCZoneEnd(zone);
            return;
        }
        is_client = true;
    } else if (line[0] == 'S') {
        if (memcmp(line, server_prefix, prefix_len) != 0) {
            TracyCZoneEnd(zone);
            return;
        }
    } else {
        TracyCZoneEnd(zone);
        return;
    }

    /* Fast path: standard 64-hex client_random followed by space */
    const char *p = line + prefix_len;
    size_t rem = len - prefix_len;
    if (__builtin_expect(rem > 65U && p[64] == ' ', 1)) {
        p += 65U;
        rem -= 65U;
    } else {
        const char *sp = memchr(p, ' ', rem);
        if (sp == nullptr) {
            TracyCZoneEnd(zone);
            return;
        }
        size_t skip = (size_t)(sp - p) + 1U;
        if (skip >= rem) {
            TracyCZoneEnd(zone);
            return;
        }
        p += skip;
        rem -= skip;
    }

    uint8_t *dst = is_client ? secrets->client_traffic_secret : secrets->server_traffic_secret;
    size_t n = 0;
#if defined(__x86_64__)
    if (__builtin_expect(cpu_has_avx2(), 1)) {
        n = parse_secret_hex_avx2(p, rem, dst);
    } else if (cpu_has_ssse3()) {
        n = parse_secret_hex_ssse3(p, rem, dst);
    } else
#endif
    {
        n = parse_secret_hex_scalar(p, rem, dst);
    }

    if (n != 0) {
        if (is_client) {
            secrets->client_secret_len = (uint8_t)n;
            secrets->has_client_secret = true;
        } else {
            secrets->server_secret_len = (uint8_t)n;
            secrets->has_server_secret = true;
        }
    }
    TracyCZoneEnd(zone);
}

/* ============================================================================
 * Linux 6.18 kTLS crypto_info Builder & Fused Midstate-Reusing Derivation
 * ============================================================================ */

int kdf_build_ktls_blob_from_key_iv(enum Tls13CipherSuite suite, const uint8_t *key, size_t key_len,
                                    const uint8_t iv[restrict static 12], uint64_t rec_seq,
                                    struct KtlsCryptoBlob out[restrict static 1])
{
    *out = (struct KtlsCryptoBlob){};
    if (key == nullptr) {
        return -EINVAL;
    }

    switch (suite) {
    case TLS13_CS_AES_128_GCM_SHA256:
        if (key_len != 16U) {
            return -EINVAL;
        }
        out->u.gcm128.info.version = KTLS_VER_1_3;
        out->u.gcm128.info.cipher_type = KTLS_CIPHER_AES_GCM_128;
        memcpy(out->u.gcm128.salt, iv, 4);
        memcpy(out->u.gcm128.iv, iv + 4, 8);
        memcpy(out->u.gcm128.key, key, 16);
        store_be64(out->u.gcm128.rec_seq, rec_seq);
        out->len = sizeof(out->u.gcm128);
        return 0;

    case TLS13_CS_AES_256_GCM_SHA384:
        if (key_len != 32U) {
            return -EINVAL;
        }
        out->u.gcm256.info.version = KTLS_VER_1_3;
        out->u.gcm256.info.cipher_type = KTLS_CIPHER_AES_GCM_256;
        memcpy(out->u.gcm256.salt, iv, 4);
        memcpy(out->u.gcm256.iv, iv + 4, 8);
        memcpy(out->u.gcm256.key, key, 32);
        store_be64(out->u.gcm256.rec_seq, rec_seq);
        out->len = sizeof(out->u.gcm256);
        return 0;

    case TLS13_CS_CHACHA20_POLY1305_SHA256:
        if (key_len != 32U) {
            return -EINVAL;
        }
        out->u.chacha.info.version = KTLS_VER_1_3;
        out->u.chacha.info.cipher_type = KTLS_CIPHER_CHACHA20_POLY1305;
        memcpy(out->u.chacha.iv, iv, 12);
        memcpy(out->u.chacha.key, key, 32);
        store_be64(out->u.chacha.rec_seq, rec_seq);
        out->len = sizeof(out->u.chacha);
        return 0;

    case TLS13_CS_AES_128_CCM_SHA256:
        if (key_len != 16U) {
            return -EINVAL;
        }
        out->u.ccm128.info.version = KTLS_VER_1_3;
        out->u.ccm128.info.cipher_type = KTLS_CIPHER_AES_CCM_128;
        memcpy(out->u.ccm128.salt, iv, 4);
        memcpy(out->u.ccm128.iv, iv + 4, 8);
        memcpy(out->u.ccm128.key, key, 16);
        store_be64(out->u.ccm128.rec_seq, rec_seq);
        out->len = sizeof(out->u.ccm128);
        return 0;

    case TLS13_CS_UNKNOWN:
    default:
        return -EOPNOTSUPP;
    }
}

#if defined(__x86_64__)
alignas(64) static uint32_t g_sha256_wk_key16_iv12[32][4];
alignas(64) static uint32_t g_sha256_wk_key32_iv12[32][4];
alignas(64) static uint64_t g_sha512_k_dup[80][2];
alignas(64) static uint64_t g_sha384_wk_stage2[80][2];
alignas(64) static uint64_t g_sha384_s1_wk6_15[10][2];
alignas(64) static uint64_t g_sha384_s3_wk6_15[10][2];
alignas(32) static uint64_t g_sha384_s1_c_pad[4];
alignas(32) static uint64_t g_sha384_s3_s1_1408_vec[4];
alignas(16) static uint64_t g_sha384_s3_s0_msb_vec[2];
alignas(16) static uint64_t g_sha384_s3_msb_len_vec[2];

static void fill_sha256_wk_table(uint32_t wk[restrict static 64], uint32_t w0, uint32_t w1,
                                 uint32_t w2, uint32_t w3, uint32_t w15)
{
    uint32_t w[64] = {};
    w[0] = w0;
    w[1] = w1;
    w[2] = w2;
    w[3] = w3;
    w[15] = w15;
    for (size_t i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15U], 7) ^ rotr32(w[i - 15U], 18) ^ (w[i - 15U] >> 3);
        uint32_t s1 = rotr32(w[i - 2U], 17) ^ rotr32(w[i - 2U], 19) ^ (w[i - 2U] >> 10);
        w[i] = w[i - 16U] + s0 + w[i - 7U] + s1;
    }
    for (size_t i = 0; i < 64; ++i) {
        wk[i] = w[i] + SHA256_K[i];
    }
}

[[gnu::constructor]] static void kdf_hot_init(void)
{
    __builtin_cpu_init();
    g_cpu_has_shani = __builtin_cpu_supports("sha") && __builtin_cpu_supports("sse4.1") &&
                      __builtin_cpu_supports("ssse3");
    g_cpu_has_ssse3 = __builtin_cpu_supports("ssse3");
    g_cpu_has_avx2 = __builtin_cpu_supports("avx2");
    g_cpu_has_avx512vl = __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vl") &&
                         __builtin_cpu_supports("avx2") && __builtin_cpu_supports("ssse3");

    uint32_t k16[64];
    uint32_t k32[64];
    uint32_t iv12[64];
    fill_sha256_wk_table(k16, 0x00100974U, 0x6c733133U, 0x206b6579U, 0x00018000U, 624U);
    fill_sha256_wk_table(k32, 0x00200974U, 0x6c733133U, 0x206b6579U, 0x00018000U, 624U);
    fill_sha256_wk_table(iv12, 0x000c0874U, 0x6c733133U, 0x20697600U, 0x01800000U, 616U);
    for (size_t g = 0; g < 16; ++g) {
        for (size_t j = 0; j < 4; ++j) {
            g_sha256_wk_key16_iv12[(g * 2U) + 0U][j] = k16[(g * 4U) + j];
            g_sha256_wk_key16_iv12[(g * 2U) + 1U][j] = iv12[(g * 4U) + j];
            g_sha256_wk_key32_iv12[(g * 2U) + 0U][j] = k32[(g * 4U) + j];
            g_sha256_wk_key32_iv12[(g * 2U) + 1U][j] = iv12[(g * 4U) + j];
        }
    }

    uint32_t s0_36 = rotr32(0x36363636U, 7) ^ rotr32(0x36363636U, 18) ^ (0x36363636U >> 3);
    uint32_t s0_5c = rotr32(0x5c5c5c5cU, 7) ^ rotr32(0x5c5c5c5cU, 18) ^ (0x5c5c5c5cU >> 3);
    for (size_t j = 0; j < 4; ++j) {
        g_s256_s1_k2_36[j] = 0x36363636U + SHA256_K[8U + j];
        g_s256_s1_k3_36[j] = 0x36363636U + SHA256_K[12U + j];
        g_s256_s1_k2_5c[j] = 0x5c5c5c5cU + SHA256_K[8U + j];
        g_s256_s1_k3_5c[j] = 0x5c5c5c5cU + SHA256_K[12U + j];
        g_s256_s1_msg1_36[j] = 0x36363636U + s0_36;
        g_s256_s1_msg1_5c[j] = 0x5c5c5c5cU + s0_5c;
        g_s256_s3_k2[j] = ((j == 0U) ? 0x80000000U : 0U) + SHA256_K[8U + j];
        g_s256_s3_k3[j] = ((j == 3U) ? 768U : 0U) + SHA256_K[12U + j];
    }

    uint64_t wk[80] = {};
    uint64_t wi[80] = {};
    wk[0] = 0x002009746c733133ULL;
    wk[1] = 0x206b657900018000ULL;
    wk[15] = 1136ULL;
    wi[0] = 0x000c08746c733133ULL;
    wi[1] = 0x2069760001800000ULL;
    wi[15] = 1128ULL;
    for (size_t i = 16; i < 80; ++i) {
        uint64_t s0k = rotr64(wk[i - 15U], 1) ^ rotr64(wk[i - 15U], 8) ^ (wk[i - 15U] >> 7);
        uint64_t s1k = rotr64(wk[i - 2U], 19) ^ rotr64(wk[i - 2U], 61) ^ (wk[i - 2U] >> 6);
        wk[i] = wk[i - 16U] + s0k + wk[i - 7U] + s1k;

        uint64_t s0i = rotr64(wi[i - 15U], 1) ^ rotr64(wi[i - 15U], 8) ^ (wi[i - 15U] >> 7);
        uint64_t s1i = rotr64(wi[i - 2U], 19) ^ rotr64(wi[i - 2U], 61) ^ (wi[i - 2U] >> 6);
        wi[i] = wi[i - 16U] + s0i + wi[i - 7U] + s1i;
    }
    for (size_t i = 0; i < 80; ++i) {
        g_sha512_k_dup[i][0] = SHA512_K[i];
        g_sha512_k_dup[i][1] = SHA512_K[i];
        g_sha384_wk_stage2[i][0] = wk[i] + SHA512_K[i];
        g_sha384_wk_stage2[i][1] = wi[i] + SHA512_K[i];
    }

    for (size_t i = 0; i < 10; ++i) {
        g_sha384_s1_wk6_15[i][0] = 0x3636363636363636ULL + SHA512_K[6U + i];
        g_sha384_s1_wk6_15[i][1] = 0x5c5c5c5c5c5c5c5cULL + SHA512_K[6U + i];
        uint64_t w3 = (i == 0U) ? 0x8000000000000000ULL : ((i == 9U) ? 1408ULL : 0ULL);
        g_sha384_s3_wk6_15[i][0] = w3 + SHA512_K[6U + i];
        g_sha384_s3_wk6_15[i][1] = w3 + SHA512_K[6U + i];
    }

    uint64_t p36 = 0x3636363636363636ULL;
    uint64_t p5c = 0x5c5c5c5c5c5c5c5cULL;
    uint64_t s1_p36 = rotr64(p36, 19) ^ rotr64(p36, 61) ^ (p36 >> 6);
    uint64_t s1_p5c = rotr64(p5c, 19) ^ rotr64(p5c, 61) ^ (p5c >> 6);
    g_sha384_s1_c_pad[0] = p36 + s1_p36;
    g_sha384_s1_c_pad[1] = p5c + s1_p5c;
    g_sha384_s1_c_pad[2] = p36 + s1_p36;
    g_sha384_s1_c_pad[3] = p5c + s1_p5c;

    uint64_t s1_1408 = rotr64(1408ULL, 19) ^ rotr64(1408ULL, 61) ^ (1408ULL >> 6);
    g_sha384_s3_s1_1408_vec[0] = 0ULL;
    g_sha384_s3_s1_1408_vec[1] = 0ULL;
    g_sha384_s3_s1_1408_vec[2] = s1_1408;
    g_sha384_s3_s1_1408_vec[3] = s1_1408;

    uint64_t msb = 0x8000000000000000ULL;
    uint64_t s0_msb = rotr64(msb, 1) ^ rotr64(msb, 8) ^ (msb >> 7);
    g_sha384_s3_s0_msb_vec[0] = s0_msb;
    g_sha384_s3_s0_msb_vec[1] = s0_msb;
    g_sha384_s3_msb_len_vec[0] = msb + 1408ULL;
    g_sha384_s3_msb_len_vec[1] = msb + 1408ULL;
}

[[gnu::target("sha,sse4.1,ssse3")]] static void
derive_ktls_sha256_shani(enum Tls13CipherSuite suite, const uint8_t secret[restrict static 32],
                         uint64_t rec_seq, struct KtlsCryptoBlob out[restrict static 1])
{
    const __m128i shuf = _mm_set_epi64x(0x0c0d0e0f08090a0bULL, 0x0405060700010203ULL);
    const __m128i iv_s0 = _mm_set_epi32(0x6a09e667, (int)0xbb67ae85U, 0x510e527f, (int)0x9b05688cU);
    const __m128i iv_s1 = _mm_set_epi32(0x3c6ef372, (int)0xa54ff53aU, 0x1f83d9ab, 0x5be0cd19);

    const __m128i sec0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(secret + 0)), shuf);
    const __m128i sec1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(secret + 16)), shuf);
    const __m128i x36 = _mm_set1_epi32(0x36363636);
    const __m128i x5c = _mm_set1_epi32(0x5c5c5c5c);

    /* Stage 1: Constant-folded 2-way SHA-NI ipad & opad midstates */
    __m128i ipad_s0 = iv_s0;
    __m128i ipad_s1 = iv_s1;
    __m128i opad_s0 = iv_s0;
    __m128i opad_s1 = iv_s1;
    sha256_shani_compress_2x_stage1(&ipad_s0, &ipad_s1, _mm_xor_si128(sec0, x36),
                                    _mm_xor_si128(sec1, x36), &opad_s0, &opad_s1,
                                    _mm_xor_si128(sec0, x5c), _mm_xor_si128(sec1, x5c));

    /* Stage 2: Inner hashes for "key" and "iv" from contiguous precomputed W+K pairs */
    const __m128i *wk_pairs =
        (const __m128i *)((suite == TLS13_CS_CHACHA20_POLY1305_SHA256) ? g_sha256_wk_key32_iv12
                                                                       : g_sha256_wk_key16_iv12);
    __m128i ik_s0 = ipad_s0;
    __m128i ik_s1 = ipad_s1;
    __m128i ii_s0 = ipad_s0;
    __m128i ii_s1 = ipad_s1;
    sha256_shani_compress_2x_precomp(&ik_s0, &ik_s1, &ii_s0, &ii_s1, wk_pairs);

    /* Stage 3: Constant-folded 2-way SHA-NI outer hashes for "key" and "iv" */
    __m128i ok_s0 = opad_s0;
    __m128i ok_s1 = opad_s1;
    __m128i oi_s0 = opad_s0;
    __m128i oi_s1 = opad_s1;
    sha256_shani_compress_2x_stage3(
        &ok_s0, &ok_s1, _mm_shuffle_epi32(_mm_unpackhi_epi64(ik_s1, ik_s0), 0x1B),
        _mm_shuffle_epi32(_mm_unpacklo_epi64(ik_s1, ik_s0), 0x1B), &oi_s0, &oi_s1,
        _mm_shuffle_epi32(_mm_unpackhi_epi64(ii_s1, ii_s0), 0x1B),
        _mm_shuffle_epi32(_mm_unpacklo_epi64(ii_s1, ii_s0), 0x1B));

    const __m128i key_be0 =
        _mm_shuffle_epi8(_mm_shuffle_epi32(_mm_unpackhi_epi64(ok_s1, ok_s0), 0x1B), shuf);
    const __m128i iv_be0 =
        _mm_shuffle_epi8(_mm_shuffle_epi32(_mm_unpackhi_epi64(oi_s1, oi_s0), 0x1B), shuf);
    const uint32_t iv_salt = (uint32_t)_mm_cvtsi128_si32(iv_be0);
    const uint64_t iv_tail = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(iv_be0, 4));

    *out = (struct KtlsCryptoBlob){};
    if (suite == TLS13_CS_AES_128_GCM_SHA256) {
        out->u.gcm128.info.version = KTLS_VER_1_3;
        out->u.gcm128.info.cipher_type = KTLS_CIPHER_AES_GCM_128;
        memcpy(out->u.gcm128.salt, &iv_salt, 4);
        memcpy(out->u.gcm128.iv, &iv_tail, 8);
        _mm_storeu_si128((__m128i *)out->u.gcm128.key, key_be0);
        store_be64(out->u.gcm128.rec_seq, rec_seq);
        out->len = sizeof(out->u.gcm128);
    } else if (suite == TLS13_CS_CHACHA20_POLY1305_SHA256) {
        const __m128i key_be1 =
            _mm_shuffle_epi8(_mm_shuffle_epi32(_mm_unpacklo_epi64(ok_s1, ok_s0), 0x1B), shuf);
        out->u.chacha.info.version = KTLS_VER_1_3;
        out->u.chacha.info.cipher_type = KTLS_CIPHER_CHACHA20_POLY1305;
        memcpy(out->u.chacha.iv, &iv_salt, 4);
        memcpy(out->u.chacha.iv + 4, &iv_tail, 8);
        _mm_storeu_si128((__m128i *)(out->u.chacha.key + 0), key_be0);
        _mm_storeu_si128((__m128i *)(out->u.chacha.key + 16), key_be1);
        store_be64(out->u.chacha.rec_seq, rec_seq);
        out->len = sizeof(out->u.chacha);
    } else {
        out->u.ccm128.info.version = KTLS_VER_1_3;
        out->u.ccm128.info.cipher_type = KTLS_CIPHER_AES_CCM_128;
        memcpy(out->u.ccm128.salt, &iv_salt, 4);
        memcpy(out->u.ccm128.iv, &iv_tail, 8);
        _mm_storeu_si128((__m128i *)out->u.ccm128.key, key_be0);
        store_be64(out->u.ccm128.rec_seq, rec_seq);
        out->len = sizeof(out->u.ccm128);
    }
}
#endif

static void derive_ktls_sha256_scalar(enum Tls13CipherSuite suite,
                                      const uint8_t secret[restrict static 32], uint64_t rec_seq,
                                      struct KtlsCryptoBlob out[restrict static 1])
{
    struct {
        uint32_t ipad_h[8];
        uint32_t opad_h[8];
        uint32_t tmp_h[8];
        uint32_t w[16];
        uint8_t key[32];
        uint8_t iv[12];
    } st;

    for (size_t i = 0; i < 8; ++i) {
        st.w[i] = load_be32(secret + (i * 4U)) ^ 0x36363636U;
    }
    for (size_t i = 8; i < 16; ++i) {
        st.w[i] = 0x36363636U;
    }
    memcpy(st.ipad_h, SHA256_IV, sizeof(SHA256_IV));
    sha256_compress_words_scalar(st.ipad_h, st.w);

    for (size_t i = 0; i < 16; ++i) {
        st.w[i] ^= (0x36363636U ^ 0x5c5c5c5cU);
    }
    memcpy(st.opad_h, SHA256_IV, sizeof(SHA256_IV));
    sha256_compress_words_scalar(st.opad_h, st.w);

    uint32_t key_len = (suite == TLS13_CS_CHACHA20_POLY1305_SHA256) ? 32U : 16U;

    /* Derive key */
    memset(st.w, 0, sizeof(st.w));
    st.w[0] = (key_len << 16) | 0x00000974U;
    st.w[1] = 0x6c733133U;
    st.w[2] = 0x206b6579U;
    st.w[3] = 0x00018000U;
    st.w[15] = 624U;
    memcpy(st.tmp_h, st.ipad_h, sizeof(st.ipad_h));
    sha256_compress_words_scalar(st.tmp_h, st.w);

    memcpy(st.w, st.tmp_h, 32U);
    st.w[8] = 0x80000000U;
    memset(&st.w[9], 0, 6U * sizeof(uint32_t));
    st.w[15] = 768U;
    memcpy(st.tmp_h, st.opad_h, sizeof(st.opad_h));
    sha256_compress_words_scalar(st.tmp_h, st.w);
    for (size_t i = 0; i < (key_len >> 2); ++i) {
        store_be32(st.key + (i * 4U), st.tmp_h[i]);
    }

    /* Derive iv */
    memset(st.w, 0, sizeof(st.w));
    st.w[0] = 0x000c0874U;
    st.w[1] = 0x6c733133U;
    st.w[2] = 0x20697600U;
    st.w[3] = 0x01800000U;
    st.w[15] = 616U;
    memcpy(st.tmp_h, st.ipad_h, sizeof(st.ipad_h));
    sha256_compress_words_scalar(st.tmp_h, st.w);

    memcpy(st.w, st.tmp_h, 32U);
    st.w[8] = 0x80000000U;
    memset(&st.w[9], 0, 6U * sizeof(uint32_t));
    st.w[15] = 768U;
    memcpy(st.tmp_h, st.opad_h, sizeof(st.opad_h));
    sha256_compress_words_scalar(st.tmp_h, st.w);
    for (size_t i = 0; i < 3; ++i) {
        store_be32(st.iv + (i * 4U), st.tmp_h[i]);
    }

    (void)kdf_build_ktls_blob_from_key_iv(suite, st.key, key_len, st.iv, rec_seq, out);
    memset_explicit(&st, 0, sizeof(st));
}

#if defined(__x86_64__)
[[gnu::always_inline, gnu::target("avx512f,avx512vl,avx2,ssse3")]] static inline void
sha512_rnd_3c(__m128i a, __m128i b, __m128i c, __m128i *d, __m128i e, __m128i f, __m128i g,
              __m128i *h, __m128i wk)
{
    __m128i dh = _mm_add_epi64(*d, *h);
    __m128i dhw = _mm_add_epi64(dh, wk);
    __m128i ch = _mm_ternarylogic_epi64(e, f, g, 0xCA);
    __m128i s1 = _mm_ternarylogic_epi64(_mm_ror_epi64(e, 14), _mm_ror_epi64(e, 18),
                                        _mm_ror_epi64(e, 41), 0x96);
    __m128i d_new = _mm_add_epi64(_mm_add_epi64(dhw, ch), s1);
    __m128i t1 = _mm_sub_epi64(d_new, *d);
    *d = d_new;
    __m128i mj = _mm_ternarylogic_epi64(a, b, c, 0xE8);
    __m128i s0 = _mm_ternarylogic_epi64(_mm_ror_epi64(a, 28), _mm_ror_epi64(a, 34),
                                        _mm_ror_epi64(a, 39), 0x96);
    *h = _mm_add_epi64(_mm_add_epi64(t1, mj), s0);
}

[[gnu::always_inline, gnu::target("avx512f,avx512vl,avx2,ssse3")]] static inline __m512i
sha512_sigma0_512(__m512i v)
{
    return _mm512_ternarylogic_epi64(_mm512_ror_epi64(v, 1), _mm512_ror_epi64(v, 8),
                                     _mm512_srli_epi64(v, 7), 0x96);
}

[[gnu::always_inline, gnu::target("avx512f,avx512vl,avx2,ssse3")]] static inline __m256i
sha512_sigma1_256(__m256i v)
{
    return _mm256_ternarylogic_epi64(_mm256_ror_epi64(v, 19), _mm256_ror_epi64(v, 61),
                                     _mm256_srli_epi64(v, 6), 0x96);
}

[[gnu::always_inline, gnu::target("avx512f,avx512vl,avx2,ssse3")]] static inline void
sha512_4r_from_ymm(const __m128i *kdup, size_t r, __m256i wlo, __m256i whi, __m128i *a, __m128i *b,
                   __m128i *c, __m128i *d, __m128i *e, __m128i *f, __m128i *g, __m128i *h)
{
    __m256i wk_lo = _mm256_add_epi64(wlo, _mm256_load_si256((const __m256i *)&kdup[r]));
    __m256i wk_hi = _mm256_add_epi64(whi, _mm256_load_si256((const __m256i *)&kdup[r + 2U]));
    sha512_rnd_3c(*a, *b, *c, d, *e, *f, *g, h, _mm256_castsi256_si128(wk_lo));
    sha512_rnd_3c(*h, *a, *b, c, *d, *e, *f, g, _mm256_extracti128_si256(wk_lo, 1));
    sha512_rnd_3c(*g, *h, *a, b, *c, *d, *e, f, _mm256_castsi256_si128(wk_hi));
    sha512_rnd_3c(*f, *g, *h, a, *b, *c, *d, e, _mm256_extracti128_si256(wk_hi, 1));
}

[[gnu::always_inline, gnu::target("avx512f,avx512vl,avx2,ssse3")]] static inline void
sha512_zmm4_step(const __m128i *kdup, size_t r, __m512i *zcur, __m512i znxt, __m512i zp2,
                 __m512i zp3, __m128i *a, __m128i *b, __m128i *c, __m128i *d, __m128i *e,
                 __m128i *f, __m128i *g, __m128i *h)
{
    __m512i wm15 = _mm512_alignr_epi64(znxt, *zcur, 2);
    __m512i wm7 = _mm512_alignr_epi64(zp3, zp2, 2);
    __m512i base = _mm512_add_epi64(_mm512_add_epi64(*zcur, wm7), sha512_sigma0_512(wm15));
    __m256i wlo = _mm256_add_epi64(_mm512_castsi512_si256(base),
                                   sha512_sigma1_256(_mm512_extracti64x4_epi64(zp3, 1)));
    __m256i wk_lo = _mm256_add_epi64(wlo, _mm256_load_si256((const __m256i *)&kdup[r]));
    sha512_rnd_3c(*a, *b, *c, d, *e, *f, *g, h, _mm256_castsi256_si128(wk_lo));
    sha512_rnd_3c(*h, *a, *b, c, *d, *e, *f, g, _mm256_extracti128_si256(wk_lo, 1));
    __m256i whi = _mm256_add_epi64(_mm512_extracti64x4_epi64(base, 1), sha512_sigma1_256(wlo));
    *zcur = _mm512_inserti64x4(_mm512_castsi256_si512(wlo), whi, 1);
    __m256i wk_hi = _mm256_add_epi64(whi, _mm256_load_si256((const __m256i *)&kdup[r + 2U]));
    sha512_rnd_3c(*g, *h, *a, b, *c, *d, *e, f, _mm256_castsi256_si128(wk_hi));
    sha512_rnd_3c(*f, *g, *h, a, *b, *c, *d, e, _mm256_extracti128_si256(wk_hi, 1));
}

[[gnu::target("avx512f,avx512vl,avx2,ssse3")]] static void
derive_ktls_sha384_avx512vl(const uint8_t secret[restrict static 48], uint64_t rec_seq,
                            struct KtlsCryptoBlob out[restrict static 1])
{
    const __m128i *kdup = (const __m128i *)g_sha512_k_dup;
    const __m128i bswap64 = _mm_set_epi8(8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);
    const __m128i pad_xor = _mm_set_epi64x(0x5c5c5c5c5c5c5c5cLL, 0x3636363636363636LL);

    /* Stage 1: Compute ipad (lane 0) & opad (lane 1) midstates simultaneously */
    __m128i a = _mm_set1_epi64x((long long)SHA384_IV[0]);
    __m128i b = _mm_set1_epi64x((long long)SHA384_IV[1]);
    __m128i c = _mm_set1_epi64x((long long)SHA384_IV[2]);
    __m128i d = _mm_set1_epi64x((long long)SHA384_IV[3]);
    __m128i e = _mm_set1_epi64x((long long)SHA384_IV[4]);
    __m128i f = _mm_set1_epi64x((long long)SHA384_IV[5]);
    __m128i g = _mm_set1_epi64x((long long)SHA384_IV[6]);
    __m128i hh = _mm_set1_epi64x((long long)SHA384_IV[7]);

    __m128i s01 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(secret + 0)), bswap64);
    __m128i s23 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(secret + 16)), bswap64);
    __m128i s45 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(secret + 32)), bswap64);
    __m128i w0 = _mm_xor_si128(_mm_unpacklo_epi64(s01, s01), pad_xor);
    __m128i w1 = _mm_xor_si128(_mm_unpackhi_epi64(s01, s01), pad_xor);
    __m128i w2 = _mm_xor_si128(_mm_unpacklo_epi64(s23, s23), pad_xor);
    __m128i w3 = _mm_xor_si128(_mm_unpackhi_epi64(s23, s23), pad_xor);
    __m128i w4 = _mm_xor_si128(_mm_unpacklo_epi64(s45, s45), pad_xor);
    __m128i w5 = _mm_xor_si128(_mm_unpackhi_epi64(s45, s45), pad_xor);

    __m256i y01 = _mm256_inserti128_si256(_mm256_castsi128_si256(w0), w1, 1);
    __m256i y23 = _mm256_inserti128_si256(_mm256_castsi128_si256(w2), w3, 1);
    __m256i y45 = _mm256_inserti128_si256(_mm256_castsi128_si256(w4), w5, 1);
    __m512i z2 = _mm512_broadcast_i32x4(pad_xor);
    __m512i z3 = z2;
    __m512i z0 = _mm512_inserti64x4(_mm512_castsi256_si512(y01), y23, 1);
    __m512i z1 = _mm512_inserti64x4(_mm512_castsi256_si512(y45), _mm512_castsi512_si256(z2), 1);

    /* Stage 1 rounds 0..5 */
    sha512_4r_from_ymm(kdup, 0, y01, y23, &a, &b, &c, &d, &e, &f, &g, &hh);
    {
        __m256i wk45 = _mm256_add_epi64(y45, _mm256_load_si256((const __m256i *)&kdup[4]));
        sha512_rnd_3c(e, f, g, &hh, a, b, c, &d, _mm256_castsi256_si128(wk45));
        sha512_rnd_3c(d, e, f, &g, hh, a, b, &c, _mm256_extracti128_si256(wk45, 1));
    }
    /* Stage 1 rounds 6..15 from precomputed pad+K */
    {
        const __m128i *s1wk = (const __m128i *)g_sha384_s1_wk6_15;
        sha512_rnd_3c(c, d, e, &f, g, hh, a, &b, _mm_load_si128(&s1wk[0]));
        sha512_rnd_3c(b, c, d, &e, f, g, hh, &a, _mm_load_si128(&s1wk[1]));
        sha512_rnd_3c(a, b, c, &d, e, f, g, &hh, _mm_load_si128(&s1wk[2]));
        sha512_rnd_3c(hh, a, b, &c, d, e, f, &g, _mm_load_si128(&s1wk[3]));
        sha512_rnd_3c(g, hh, a, &b, c, d, e, &f, _mm_load_si128(&s1wk[4]));
        sha512_rnd_3c(f, g, hh, &a, b, c, d, &e, _mm_load_si128(&s1wk[5]));
        sha512_rnd_3c(e, f, g, &hh, a, b, c, &d, _mm_load_si128(&s1wk[6]));
        sha512_rnd_3c(d, e, f, &g, hh, a, b, &c, _mm_load_si128(&s1wk[7]));
        sha512_rnd_3c(c, d, e, &f, g, hh, a, &b, _mm_load_si128(&s1wk[8]));
        sha512_rnd_3c(b, c, d, &e, f, g, hh, &a, _mm_load_si128(&s1wk[9]));
    }
    /* Stage 1 rounds 16..19 (W[9..12]=pad, W[14..15]=pad) */
    {
        __m512i base = _mm512_add_epi64(z0, sha512_sigma0_512(_mm512_alignr_epi64(z1, z0, 2)));
        __m256i w1617 = _mm256_add_epi64(_mm512_castsi512_si256(base),
                                         _mm256_load_si256((const __m256i *)g_sha384_s1_c_pad));
        __m256i w1819 = _mm256_add_epi64(
            _mm256_add_epi64(_mm512_extracti64x4_epi64(base, 1), _mm512_castsi512_si256(z2)),
            sha512_sigma1_256(w1617));
        z0 = _mm512_inserti64x4(_mm512_castsi256_si512(w1617), w1819, 1);
        sha512_4r_from_ymm(kdup, 16, w1617, w1819, &a, &b, &c, &d, &e, &f, &g, &hh);
    }
    sha512_zmm4_step(kdup, 20, &z1, z2, z3, z0, &e, &f, &g, &hh, &a, &b, &c, &d);
    sha512_zmm4_step(kdup, 24, &z2, z3, z0, z1, &a, &b, &c, &d, &e, &f, &g, &hh);
    sha512_zmm4_step(kdup, 28, &z3, z0, z1, z2, &e, &f, &g, &hh, &a, &b, &c, &d);
    for (size_t r = 32; r < 80; r += 16) {
        sha512_zmm4_step(kdup, r + 0U, &z0, z1, z2, z3, &a, &b, &c, &d, &e, &f, &g, &hh);
        sha512_zmm4_step(kdup, r + 4U, &z1, z2, z3, z0, &e, &f, &g, &hh, &a, &b, &c, &d);
        sha512_zmm4_step(kdup, r + 8U, &z2, z3, z0, z1, &a, &b, &c, &d, &e, &f, &g, &hh);
        sha512_zmm4_step(kdup, r + 12U, &z3, z0, z1, z2, &e, &f, &g, &hh, &a, &b, &c, &d);
    }

    __m128i st0 = _mm_add_epi64(a, _mm_set1_epi64x((long long)SHA384_IV[0]));
    __m128i st1 = _mm_add_epi64(b, _mm_set1_epi64x((long long)SHA384_IV[1]));
    __m128i st2 = _mm_add_epi64(c, _mm_set1_epi64x((long long)SHA384_IV[2]));
    __m128i st3 = _mm_add_epi64(d, _mm_set1_epi64x((long long)SHA384_IV[3]));
    __m128i st4 = _mm_add_epi64(e, _mm_set1_epi64x((long long)SHA384_IV[4]));
    __m128i st5 = _mm_add_epi64(f, _mm_set1_epi64x((long long)SHA384_IV[5]));
    __m128i st6 = _mm_add_epi64(g, _mm_set1_epi64x((long long)SHA384_IV[6]));
    __m128i st7 = _mm_add_epi64(hh, _mm_set1_epi64x((long long)SHA384_IV[7]));

    const __m128i op0 = _mm_unpackhi_epi64(st0, st0);
    const __m128i op1 = _mm_unpackhi_epi64(st1, st1);
    const __m128i op2 = _mm_unpackhi_epi64(st2, st2);
    const __m128i op3 = _mm_unpackhi_epi64(st3, st3);
    const __m128i op4 = _mm_unpackhi_epi64(st4, st4);
    const __m128i op5 = _mm_unpackhi_epi64(st5, st5);
    const __m128i op6 = _mm_unpackhi_epi64(st6, st6);
    const __m128i op7 = _mm_unpackhi_epi64(st7, st7);

    const __m128i ip0 = _mm_unpacklo_epi64(st0, st0);
    const __m128i ip1 = _mm_unpacklo_epi64(st1, st1);
    const __m128i ip2 = _mm_unpacklo_epi64(st2, st2);
    const __m128i ip3 = _mm_unpacklo_epi64(st3, st3);
    const __m128i ip4 = _mm_unpacklo_epi64(st4, st4);
    const __m128i ip5 = _mm_unpacklo_epi64(st5, st5);

    /* Stage 2: Inner hashes for "key" (lane 0) & "iv" (lane 1) using precomputed W+K */
    a = ip0;
    b = ip1;
    c = ip2;
    d = ip3;
    e = ip4;
    f = ip5;
    g = _mm_unpacklo_epi64(st6, st6);
    hh = _mm_unpacklo_epi64(st7, st7);
    {
        const __m128i *wk2 = (const __m128i *)g_sha384_wk_stage2;
        for (size_t r = 0; r < 80; r += 8) {
            sha512_rnd_3c(a, b, c, &d, e, f, g, &hh, _mm_load_si128(&wk2[r + 0U]));
            sha512_rnd_3c(hh, a, b, &c, d, e, f, &g, _mm_load_si128(&wk2[r + 1U]));
            sha512_rnd_3c(g, hh, a, &b, c, d, e, &f, _mm_load_si128(&wk2[r + 2U]));
            sha512_rnd_3c(f, g, hh, &a, b, c, d, &e, _mm_load_si128(&wk2[r + 3U]));
            sha512_rnd_3c(e, f, g, &hh, a, b, c, &d, _mm_load_si128(&wk2[r + 4U]));
            sha512_rnd_3c(d, e, f, &g, hh, a, b, &c, _mm_load_si128(&wk2[r + 5U]));
            sha512_rnd_3c(c, d, e, &f, g, hh, a, &b, _mm_load_si128(&wk2[r + 6U]));
            sha512_rnd_3c(b, c, d, &e, f, g, hh, &a, _mm_load_si128(&wk2[r + 7U]));
        }
    }

    /* Stage 3: Outer hashes for "key" (lane 0) & "iv" (lane 1) with zero/const schedule folding */
    __m128i h0 = _mm_add_epi64(ip0, a);
    __m128i h1 = _mm_add_epi64(ip1, b);
    __m128i h2 = _mm_add_epi64(ip2, c);
    __m128i h3 = _mm_add_epi64(ip3, d);
    __m128i h4 = _mm_add_epi64(ip4, e);
    __m128i h5 = _mm_add_epi64(ip5, f);

    a = op0;
    b = op1;
    c = op2;
    d = op3;
    e = op4;
    f = op5;
    g = op6;
    hh = op7;

    y01 = _mm256_inserti128_si256(_mm256_castsi128_si256(h0), h1, 1);
    y23 = _mm256_inserti128_si256(_mm256_castsi128_si256(h2), h3, 1);
    y45 = _mm256_inserti128_si256(_mm256_castsi128_si256(h4), h5, 1);
    z0 = _mm512_inserti64x4(_mm512_castsi256_si512(y01), y23, 1);
    z1 = _mm512_inserti64x4(
        _mm512_castsi256_si512(y45),
        _mm256_castsi128_si256(_mm_set1_epi64x((long long)0x8000000000000000ULL)), 1);
    z3 = _mm512_inserti64x4(
        _mm512_setzero_si512(),
        _mm256_inserti128_si256(_mm256_setzero_si256(), _mm_set1_epi64x(1408LL), 1), 1);

    /* Stage 3 rounds 0..5 */
    sha512_4r_from_ymm(kdup, 0, y01, y23, &a, &b, &c, &d, &e, &f, &g, &hh);
    {
        __m256i wk45 = _mm256_add_epi64(y45, _mm256_load_si256((const __m256i *)&kdup[4]));
        sha512_rnd_3c(e, f, g, &hh, a, b, c, &d, _mm256_castsi256_si128(wk45));
        sha512_rnd_3c(d, e, f, &g, hh, a, b, &c, _mm256_extracti128_si256(wk45, 1));
    }
    /* Stage 3 rounds 6..15 from precomputed const+K */
    {
        const __m128i *s3wk = (const __m128i *)g_sha384_s3_wk6_15;
        sha512_rnd_3c(c, d, e, &f, g, hh, a, &b, _mm_load_si128(&s3wk[0]));
        sha512_rnd_3c(b, c, d, &e, f, g, hh, &a, _mm_load_si128(&s3wk[1]));
        sha512_rnd_3c(a, b, c, &d, e, f, g, &hh, _mm_load_si128(&s3wk[2]));
        sha512_rnd_3c(hh, a, b, &c, d, e, f, &g, _mm_load_si128(&s3wk[3]));
        sha512_rnd_3c(g, hh, a, &b, c, d, e, &f, _mm_load_si128(&s3wk[4]));
        sha512_rnd_3c(f, g, hh, &a, b, c, d, &e, _mm_load_si128(&s3wk[5]));
        sha512_rnd_3c(e, f, g, &hh, a, b, c, &d, _mm_load_si128(&s3wk[6]));
        sha512_rnd_3c(d, e, f, &g, hh, a, b, &c, _mm_load_si128(&s3wk[7]));
        sha512_rnd_3c(c, d, e, &f, g, hh, a, &b, _mm_load_si128(&s3wk[8]));
        sha512_rnd_3c(b, c, d, &e, f, g, hh, &a, _mm_load_si128(&s3wk[9]));
    }
    /* Stage 3 rounds 16..27 (W[7..14]=0) */
    {
        __m512i base16 = _mm512_add_epi64(z0, sha512_sigma0_512(_mm512_alignr_epi64(z1, z0, 2)));
        __m256i w1617 =
            _mm256_add_epi64(_mm512_castsi512_si256(base16),
                             _mm256_load_si256((const __m256i *)g_sha384_s3_s1_1408_vec));
        __m256i w1819 =
            _mm256_add_epi64(_mm512_extracti64x4_epi64(base16, 1), sha512_sigma1_256(w1617));
        z0 = _mm512_inserti64x4(_mm512_castsi256_si512(w1617), w1819, 1);
        sha512_4r_from_ymm(kdup, 16, w1617, w1819, &a, &b, &c, &d, &e, &f, &g, &hh);

        __m128i s0_w5 = _mm_ternarylogic_epi64(_mm_ror_epi64(h5, 1), _mm_ror_epi64(h5, 8),
                                               _mm_srli_epi64(h5, 7), 0x96);
        __m256i s0_56 =
            _mm256_inserti128_si256(_mm256_castsi128_si256(s0_w5),
                                    _mm_load_si128((const __m128i *)g_sha384_s3_s0_msb_vec), 1);
        __m256i w2021 = _mm256_add_epi64(_mm256_add_epi64(y45, s0_56), sha512_sigma1_256(w1819));
        __m256i b2223 = _mm256_inserti128_si256(
            _mm256_castsi128_si256(_mm_load_si128((const __m128i *)g_sha384_s3_msb_len_vec)),
            _mm256_castsi256_si128(w1617), 1);
        __m256i w2223 = _mm256_add_epi64(b2223, sha512_sigma1_256(w2021));
        z1 = _mm512_inserti64x4(_mm512_castsi256_si512(w2021), w2223, 1);
        sha512_4r_from_ymm(kdup, 20, w2021, w2223, &e, &f, &g, &hh, &a, &b, &c, &d);

        __m512i b2427 = _mm512_alignr_epi64(z1, z0, 2);
        __m256i w2425 = _mm256_add_epi64(_mm512_castsi512_si256(b2427), sha512_sigma1_256(w2223));
        __m256i w2627 =
            _mm256_add_epi64(_mm512_extracti64x4_epi64(b2427, 1), sha512_sigma1_256(w2425));
        z2 = _mm512_inserti64x4(_mm512_castsi256_si512(w2425), w2627, 1);
        sha512_4r_from_ymm(kdup, 24, w2425, w2627, &a, &b, &c, &d, &e, &f, &g, &hh);
    }
    sha512_zmm4_step(kdup, 28, &z3, z0, z1, z2, &e, &f, &g, &hh, &a, &b, &c, &d);
    for (size_t r = 32; r < 64; r += 16) {
        sha512_zmm4_step(kdup, r + 0U, &z0, z1, z2, z3, &a, &b, &c, &d, &e, &f, &g, &hh);
        sha512_zmm4_step(kdup, r + 4U, &z1, z2, z3, z0, &e, &f, &g, &hh, &a, &b, &c, &d);
        sha512_zmm4_step(kdup, r + 8U, &z2, z3, z0, z1, &a, &b, &c, &d, &e, &f, &g, &hh);
        sha512_zmm4_step(kdup, r + 12U, &z3, z0, z1, z2, &e, &f, &g, &hh, &a, &b, &c, &d);
    }
    sha512_zmm4_step(kdup, 64, &z0, z1, z2, z3, &a, &b, &c, &d, &e, &f, &g, &hh);
    sha512_zmm4_step(kdup, 68, &z1, z2, z3, z0, &e, &f, &g, &hh, &a, &b, &c, &d);
    sha512_zmm4_step(kdup, 72, &z2, z3, z0, z1, &a, &b, &c, &d, &e, &f, &g, &hh);
    /* Final 4 rounds (76..79): no z3 writeback, round 79 skips dead e update */
    {
        __m512i base = _mm512_add_epi64(_mm512_add_epi64(z3, _mm512_alignr_epi64(z2, z1, 2)),
                                        sha512_sigma0_512(_mm512_alignr_epi64(z0, z3, 2)));
        __m256i w7677 = _mm256_add_epi64(_mm512_castsi512_si256(base),
                                         sha512_sigma1_256(_mm512_extracti64x4_epi64(z2, 1)));
        __m256i wk7677 = _mm256_add_epi64(w7677, _mm256_load_si256((const __m256i *)&kdup[76]));
        sha512_rnd_3c(e, f, g, &hh, a, b, c, &d, _mm256_castsi256_si128(wk7677));
        sha512_rnd_3c(d, e, f, &g, hh, a, b, &c, _mm256_extracti128_si256(wk7677, 1));
        __m256i w7879 =
            _mm256_add_epi64(_mm512_extracti64x4_epi64(base, 1), sha512_sigma1_256(w7677));
        __m256i wk7879 = _mm256_add_epi64(w7879, _mm256_load_si256((const __m256i *)&kdup[78]));
        sha512_rnd_3c(c, d, e, &f, g, hh, a, &b, _mm256_castsi256_si128(wk7879));
        {
            __m128i hw_ = _mm_add_epi64(a, _mm256_extracti128_si256(wk7879, 1));
            __m128i ch_ = _mm_ternarylogic_epi64(f, g, hh, 0xCA);
            __m128i s1_ = _mm_ternarylogic_epi64(_mm_ror_epi64(f, 14), _mm_ror_epi64(f, 18),
                                                 _mm_ror_epi64(f, 41), 0x96);
            __m128i t1_ = _mm_add_epi64(_mm_add_epi64(hw_, ch_), s1_);
            __m128i mj_ = _mm_ternarylogic_epi64(b, c, d, 0xE8);
            __m128i s0_ = _mm_ternarylogic_epi64(_mm_ror_epi64(b, 28), _mm_ror_epi64(b, 34),
                                                 _mm_ror_epi64(b, 39), 0x96);
            a = _mm_add_epi64(_mm_add_epi64(t1_, mj_), s0_);
        }
    }

    const __m128i res0 = _mm_add_epi64(op0, a);
    const __m128i res1 = _mm_add_epi64(op1, b);
    const __m128i res2 = _mm_add_epi64(op2, c);
    const __m128i res3 = _mm_add_epi64(op3, d);

    const __m128i key01 = _mm_shuffle_epi8(_mm_unpacklo_epi64(res0, res1), bswap64);
    const __m128i key23 = _mm_shuffle_epi8(_mm_unpacklo_epi64(res2, res3), bswap64);
    const __m128i iv01 = _mm_shuffle_epi8(_mm_unpackhi_epi64(res0, res1), bswap64);
    const uint32_t iv_salt = (uint32_t)_mm_cvtsi128_si32(iv01);
    const uint64_t iv_tail = (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(iv01, 4));

    *out = (struct KtlsCryptoBlob){};
    out->u.gcm256.info.version = KTLS_VER_1_3;
    out->u.gcm256.info.cipher_type = KTLS_CIPHER_AES_GCM_256;
    store_be64(out->u.gcm256.rec_seq, rec_seq);
    out->len = sizeof(out->u.gcm256);
    _mm_storeu_si128((__m128i *)(out->u.gcm256.key + 0), key01);
    _mm_storeu_si128((__m128i *)(out->u.gcm256.key + 16), key23);
    memcpy(out->u.gcm256.salt, &iv_salt, 4);
    memcpy(out->u.gcm256.iv, &iv_tail, 8);
}

#endif

static void derive_ktls_sha384(const uint8_t secret[restrict static 48], uint64_t rec_seq,
                               struct KtlsCryptoBlob out[restrict static 1])
{
    struct {
        uint64_t ipad_h[8];
        uint64_t opad_h[8];
        uint64_t tmp_h[8];
        uint64_t w[16];
    } st;

    for (size_t i = 0; i < 6; ++i) {
        st.w[i] = load_be64(secret + (i * 8U)) ^ 0x3636363636363636ULL;
    }
    for (size_t i = 6; i < 16; ++i) {
        st.w[i] = 0x3636363636363636ULL;
    }
    memcpy(st.ipad_h, SHA384_IV, sizeof(SHA384_IV));
    sha384_compress_words(st.ipad_h, st.w);

    for (size_t i = 0; i < 16; ++i) {
        st.w[i] ^= (0x3636363636363636ULL ^ 0x5c5c5c5c5c5c5c5cULL);
    }
    memcpy(st.opad_h, SHA384_IV, sizeof(SHA384_IV));
    sha384_compress_words(st.opad_h, st.w);

    *out = (struct KtlsCryptoBlob){};
    out->u.gcm256.info.version = KTLS_VER_1_3;
    out->u.gcm256.info.cipher_type = KTLS_CIPHER_AES_GCM_256;
    store_be64(out->u.gcm256.rec_seq, rec_seq);
    out->len = sizeof(out->u.gcm256);

    /* 1. Derive "key" (32B) */
    memset(st.w, 0, sizeof(st.w));
    st.w[0] = 0x002009746c733133ULL;
    st.w[1] = 0x206b657900018000ULL;
    st.w[15] = 1136ULL;
    memcpy(st.tmp_h, st.ipad_h, sizeof(st.ipad_h));
    sha384_compress_words(st.tmp_h, st.w);

    memcpy(st.w, st.tmp_h, 48U);
    st.w[6] = 0x8000000000000000ULL;
    memset(&st.w[7], 0, 8U * sizeof(uint64_t));
    st.w[15] = 1408ULL;
    memcpy(st.tmp_h, st.opad_h, sizeof(st.opad_h));
    sha384_compress_words(st.tmp_h, st.w);
    for (size_t i = 0; i < 4; ++i) {
        store_be64(out->u.gcm256.key + (i * 8U), st.tmp_h[i]);
    }

    /* 2. Derive "iv" (12B) */
    memset(st.w, 0, sizeof(st.w));
    st.w[0] = 0x000c08746c733133ULL;
    st.w[1] = 0x2069760001800000ULL;
    st.w[15] = 1128ULL;
    memcpy(st.tmp_h, st.ipad_h, sizeof(st.ipad_h));
    sha384_compress_words(st.tmp_h, st.w);

    memcpy(st.w, st.tmp_h, 48U);
    st.w[6] = 0x8000000000000000ULL;
    memset(&st.w[7], 0, 8U * sizeof(uint64_t));
    st.w[15] = 1408ULL;
    memcpy(st.tmp_h, st.opad_h, sizeof(st.opad_h));
    sha384_compress_words(st.tmp_h, st.w);

    store_be32(out->u.gcm256.salt, (uint32_t)(st.tmp_h[0] >> 32));
    store_be32(out->u.gcm256.iv, (uint32_t)(st.tmp_h[0] & 0xFFFFFFFFULL));
    store_be32(out->u.gcm256.iv + 4, (uint32_t)(st.tmp_h[1] >> 32));

    memset_explicit(&st, 0, sizeof(st));
}

int kdf_derive_ktls_blob(enum Tls13CipherSuite suite, const uint8_t *traffic_secret,
                         size_t secret_len, uint64_t rec_seq,
                         struct KtlsCryptoBlob out[restrict static 1])
{
    TracyCZoneN(zone, "kdf_derive_ktls_blob", true);
    if (traffic_secret == nullptr) {
        TracyCZoneEnd(zone);
        return -EINVAL;
    }

    switch (suite) {
    case TLS13_CS_AES_128_GCM_SHA256:
    case TLS13_CS_AES_128_CCM_SHA256:
    case TLS13_CS_CHACHA20_POLY1305_SHA256:
        if (secret_len != 32U) {
            TracyCZoneEnd(zone);
            return -EINVAL;
        }
#if defined(__x86_64__)
        if (__builtin_expect(cpu_has_shani(), 1)) {
            derive_ktls_sha256_shani(suite, traffic_secret, rec_seq, out);
        } else
#endif
        {
            derive_ktls_sha256_scalar(suite, traffic_secret, rec_seq, out);
        }
        TracyCZoneEnd(zone);
        return 0;

    case TLS13_CS_AES_256_GCM_SHA384:
        if (secret_len != 48U) {
            TracyCZoneEnd(zone);
            return -EINVAL;
        }
#if defined(__x86_64__)
        if (__builtin_expect(cpu_has_avx512vl(), 1)) {
            derive_ktls_sha384_avx512vl(traffic_secret, rec_seq, out);
        } else
#endif
        {
            derive_ktls_sha384(traffic_secret, rec_seq, out);
        }
        TracyCZoneEnd(zone);
        return 0;

    case TLS13_CS_UNKNOWN:
    default:
        TracyCZoneEnd(zone);
        return -EOPNOTSUPP;
    }
}

void kdf_wipe_secrets(struct Tls13AppSecrets secrets[restrict static 1])
{
    memset_explicit(secrets, 0, sizeof(*secrets));
}

void kdf_wipe_blob(struct KtlsCryptoBlob blob[restrict static 1])
{
    memset_explicit(blob, 0, sizeof(*blob));
}

#ifndef KETTLES_C23_DEFS_H
#define KETTLES_C23_DEFS_H

#include <stddef.h>
#include <stdint.h>

#if !defined(__STDC_VERSION__) || (__STDC_VERSION__ < 202311L)
#error "kettles requires ISO/IEC 9899:2024 (C23)"
#endif

#if defined(__has_c_attribute)
#if __has_c_attribute(__unsequenced__)
#define KTLS_UNSEQUENCED [[__unsequenced__]]
#else
#define KTLS_UNSEQUENCED
#endif
#if __has_c_attribute(__reproducible__)
#define KTLS_REPRODUCIBLE [[__reproducible__]]
#else
#define KTLS_REPRODUCIBLE
#endif
#else
#define KTLS_UNSEQUENCED
#define KTLS_REPRODUCIBLE
#endif

constexpr size_t KTLS_CACHE_LINE = 64;
constexpr size_t KTLS_PAGE_SIZE = 4096;

/*
 * Standard 1-byte status enum used across kettles subsystems.
 * Maps cleanly to positive Linux errno values where appropriate.
 */
enum KettlesErr : uint8_t {
    KETTLES_OK = 0,
    KETTLES_ERR_INVAL = 1,
    KETTLES_ERR_NOMEM = 2,
    KETTLES_ERR_IO = 3,
    KETTLES_ERR_AGAIN = 4,
    KETTLES_ERR_UNSUPPORTED = 5,
    KETTLES_ERR_AUTH = 6,
    KETTLES_ERR_NOKEY = 7,
    KETTLES_ERR_TIMEOUT = 8,
    KETTLES_ERR_OVERFLOW = 9,
    KETTLES_ERR_FULL = 10,
    KETTLES_ERR_PROTO = 11,
};

static_assert(sizeof(enum KettlesErr) == 1);

#endif /* KETTLES_C23_DEFS_H */

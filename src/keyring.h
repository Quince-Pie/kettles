/*
 * Raw Linux keyring syscalls (SYS_keyctl / SYS_add_key / SYS_request_key) —
 * ZERO libkeyutils dependency.
 */
#ifndef KETTLES_KEYRING_H
#define KETTLES_KEYRING_H

#include "c23_defs.h"
#include "uapi_618.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Read raw payload of kernel key `serial` into `buf[0..cap)`.
 * Writes actual payload byte length into `*out_len`.
 * Returns 0 on success, -EMSGSIZE if payload > cap, or negative errno.
 */
[[nodiscard]] int keyring_read(int32_t serial, size_t cap, uint8_t *restrict buf,
                               size_t out_len[restrict static 1]);

/*
 * Read kernel key description string ("type;uid;gid;perm;description") into `buf`.
 * Extracts just the final description field after the 4th ';' into `desc_out` if non-null.
 * Returns 0 on success or negative errno.
 */
[[nodiscard]] int keyring_describe(int32_t serial, size_t cap, char *restrict buf,
                                   const char *desc_out[restrict static 1]);

/*
 * Link a named keyring (e.g. ".nfs", ".nfsd") into the process keyring if it exists.
 * Returns 0 on success or negative errno (-ENOKEY if keyring does not exist).
 */
[[nodiscard]] int keyring_link_named(const char *name);

/*
 * Instantiate a temporary "user" key in KEY_SPEC_PROCESS_KEYRING holding the verified
 * remote peer identity (e.g. X.509 leaf DER or SHA-256 subject fingerprint) so NFSD's
 * svc_tcp_handshake_done() observes a genuine non-zero key_serial_t and sets XPT_PEER_AUTH.
 * Returns positive key serial (> 0) on success, or negative errno.
 */
[[nodiscard]] int32_t keyring_add_peer_identity(const char *description, const uint8_t *payload,
                                                size_t payload_len, uint32_t timeout_secs);

/*
 * Convert DER-encoded certificate or PKCS#8 private key payload from a kernel key into
 * PEM text (or pass through directly if the key payload is already PEM).
 * Returns 0 on success and writes null-terminated length (excluding NUL) to `*out_len`.
 */
[[nodiscard]] int keyring_key_to_pem(size_t raw_len, const uint8_t *restrict raw,
                                     const char *pem_label, size_t out_cap, char *restrict out_pem,
                                     size_t out_len[restrict static 1]);

#endif /* KETTLES_KEYRING_H */

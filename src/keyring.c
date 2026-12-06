#include "keyring.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>

static inline long sys_add_key(const char *type, const char *description, const void *payload,
                               size_t plen, int32_t keyring)
{
    long r = syscall(K618_NR_ADD_KEY, type, description, payload, plen, (long)keyring);
    return r < 0 ? -errno : r;
}

static inline long sys_request_key(const char *type, const char *description,
                                   const char *callout_info, int32_t dest_keyring)
{
    long r = syscall(K618_NR_REQUEST_KEY, type, description, callout_info, (long)dest_keyring);
    return r < 0 ? -errno : r;
}

static inline long sys_keyctl(int cmd, unsigned long arg2, unsigned long arg3, unsigned long arg4,
                              unsigned long arg5)
{
    long r = syscall(K618_NR_KEYCTL, cmd, arg2, arg3, arg4, arg5);
    return r < 0 ? -errno : r;
}

int keyring_read(int32_t serial, size_t cap, uint8_t *restrict buf,
                 size_t out_len[restrict static 1])
{
    *out_len = 0;
    if (serial <= 0) {
        return -EINVAL;
    }
    long r = sys_keyctl(K618_KEYCTL_READ, (unsigned long)(uint32_t)serial,
                        (unsigned long)(uintptr_t)buf, cap, 0);
    if (r < 0) {
        return (int)r;
    }
    size_t sz = (size_t)r;
    if (sz > cap) {
        return -EMSGSIZE;
    }
    *out_len = sz;
    return 0;
}

int keyring_describe(int32_t serial, size_t cap, char *restrict buf,
                     const char *desc_out[restrict static 1])
{
    *desc_out = nullptr;
    if (serial <= 0 || cap == 0) {
        return -EINVAL;
    }
    long r = sys_keyctl(K618_KEYCTL_DESCRIBE, (unsigned long)(uint32_t)serial,
                        (unsigned long)(uintptr_t)buf, cap, 0);
    if (r < 0) {
        return (int)r;
    }
    size_t sz = (size_t)r;
    if (sz == 0 || sz > cap) {
        return -EMSGSIZE;
    }
    buf[sz - 1U] = '\0';

    /* Format: "type;uid;gid;perm;description" */
    const char *p = buf;
    for (int semis = 0; semis < 4; ++semis) {
        const char *next = strchr(p, ';');
        if (next == nullptr) {
            return -EBADMSG;
        }
        p = next + 1;
    }
    *desc_out = p;
    return 0;
}

int keyring_link_named(const char *name)
{
    if (name == nullptr || name[0] == '\0') {
        return -EINVAL;
    }
    long proc_kr = sys_keyctl(K618_KEYCTL_GET_KEYRING_ID,
                              (unsigned long)(int64_t)KEY_SPEC_PROCESS_KEYRING, 1UL, 0, 0);
    if (proc_kr < 0) {
        return (int)proc_kr;
    }
    long kr = sys_request_key("keyring", name, nullptr, 0);
    if (kr < 0) {
        return (int)kr;
    }
    long r = sys_keyctl(K618_KEYCTL_LINK, (unsigned long)kr, (unsigned long)proc_kr, 0, 0);
    return r < 0 ? (int)r : 0;
}

int32_t keyring_add_peer_identity(const char *description, const uint8_t *payload,
                                  size_t payload_len, uint32_t timeout_secs)
{
    if (description == nullptr || payload == nullptr || payload_len == 0) {
        return -EINVAL;
    }
    long proc_kr = sys_keyctl(K618_KEYCTL_GET_KEYRING_ID,
                              (unsigned long)(int64_t)KEY_SPEC_PROCESS_KEYRING, 1UL, 0, 0);
    if (proc_kr < 0) {
        return (int32_t)proc_kr;
    }
    long serial = sys_add_key("user", description, payload, payload_len, (int32_t)proc_kr);
    if (serial < 0) {
        return (int32_t)serial;
    }
    if (timeout_secs > 0) {
        (void)sys_keyctl(K618_KEYCTL_SET_TIMEOUT, (unsigned long)serial,
                         (unsigned long)timeout_secs, 0, 0);
    }
    return (int32_t)serial;
}

int keyring_key_to_pem(size_t raw_len, const uint8_t *restrict raw, const char *pem_label,
                       size_t out_cap, char *restrict out_pem, size_t out_len[restrict static 1])
{
    *out_len = 0;
    if (raw_len == 0 || pem_label == nullptr) {
        return -EINVAL;
    }

    /* Already PEM? Pass through directly. */
    if (raw_len >= 11 && memcmp(raw, "-----BEGIN ", 11) == 0) {
        if (raw_len + 1U > out_cap) {
            return -EMSGSIZE;
        }
        memcpy(out_pem, raw, raw_len);
        out_pem[raw_len] = '\0';
        *out_len = raw_len;
        return 0;
    }

    static constexpr char b64_tbl[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    size_t label_len = strlen(pem_label);
    size_t b64_chars = ((raw_len + 2U) / 3U) * 4U;
    size_t lines = (b64_chars + 63U) / 64U;
    size_t needed = (11U + label_len + 6U) + b64_chars + lines + (9U + label_len + 6U) + 1U;
    if (needed > out_cap) {
        return -EMSGSIZE;
    }

    size_t pos = 0;
    memcpy(out_pem + pos, "-----BEGIN ", 11);
    pos += 11;
    memcpy(out_pem + pos, pem_label, label_len);
    pos += label_len;
    memcpy(out_pem + pos, "-----\n", 6);
    pos += 6;

    size_t col = 0;
    for (size_t i = 0; i < raw_len; i += 3) {
        uint32_t b0 = raw[i];
        uint32_t b1 = (i + 1U < raw_len) ? raw[i + 1U] : 0U;
        uint32_t b2 = (i + 2U < raw_len) ? raw[i + 2U] : 0U;
        uint32_t triple = (b0 << 16) | (b1 << 8) | b2;

        char quad[4] = {
            b64_tbl[(triple >> 18) & 0x3FU],
            b64_tbl[(triple >> 12) & 0x3FU],
            (char)((i + 1U < raw_len) ? b64_tbl[(triple >> 6) & 0x3FU] : '='),
            (char)((i + 2U < raw_len) ? b64_tbl[triple & 0x3FU] : '='),
        };
        for (size_t k = 0; k < 4; ++k) {
            out_pem[pos++] = quad[k];
            col++;
            if (col == 64U) {
                out_pem[pos++] = '\n';
                col = 0;
            }
        }
    }
    if (col != 0) {
        out_pem[pos++] = '\n';
    }

    memcpy(out_pem + pos, "-----END ", 9);
    pos += 9;
    memcpy(out_pem + pos, pem_label, label_len);
    pos += label_len;
    memcpy(out_pem + pos, "-----\n", 6);
    pos += 6;
    out_pem[pos] = '\0';

    *out_len = pos;
    return 0;
}

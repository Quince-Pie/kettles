/*
 * Zero-libnl Generic Netlink codec & socket setup for Linux 6.18 net/handshake.
 *
 * Strictly implements the wire protocol verified in:
 *   material/linux-6.18/net/handshake/genl.c
 *   material/linux-6.18/net/handshake/netlink.c
 *   material/linux-6.18/net/handshake/tlshd.c
 */
#ifndef KETTLES_GENL_H
#define KETTLES_GENL_H

#include "c23_defs.h"
#include "uapi_618.h"

#include <stddef.h>
#include <stdint.h>

constexpr size_t GENL_MAX_PEERIDS = 5;
constexpr size_t GENL_MAX_PEERNAME = 256;

struct GenlHandshakeFamily {
    uint16_t family_id;
    uint32_t tlshd_mcgrp_id;
};

struct GenlAcceptInfo {
    int32_t sockfd;
    enum HandshakeMsgType msg_type;
    enum HandshakeAuthMode auth_mode;
    uint32_t timeout_ms;
    int32_t cert_serial;
    int32_t privkey_serial;
    uint32_t keyring_serial;
    uint32_t num_peerids;
    uint32_t peerids[GENL_MAX_PEERIDS];
    char peername[GENL_MAX_PEERNAME];
    bool has_cert;
    bool has_peername;
};

enum GenlMsgKind : uint8_t {
    GENL_MSG_UNKNOWN = 0,
    GENL_MSG_ERROR = 1,
    GENL_MSG_READY = 2,
    GENL_MSG_ACCEPT_REPLY = 3,
    GENL_MSG_NOOP = 4,
};

struct GenlParsedMsg {
    enum GenlMsgKind kind;
    uint32_t seq;
    int32_t error; /* negative errno when kind == GENL_MSG_ERROR (0 = ACK) */
    uint32_t ready_handler_class;
    struct GenlAcceptInfo accept;
};

/*
 * Resolve the Linux 6.18 "handshake" generic netlink family ID and "tlshd"
 * multicast group ID via CTRL_CMD_GETFAMILY.
 * Returns 0 on success or negative errno (-ENOENT if handshake family absent).
 */
[[nodiscard]] int genl_resolve_handshake_family(struct GenlHandshakeFamily out[restrict static 1]);

/*
 * Create a hardened AF_NETLINK (NETLINK_GENERIC) socket:
 *   SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_CAP_ACK, NETLINK_NO_ENOBUFS,
 *   connected to kernel portid 0 to reject non-kernel unicast spoofing.
 * If `mcgrp_id != 0`, subscribes to that multicast group via NETLINK_ADD_MEMBERSHIP.
 * Returns fd >= 0 or negative errno.
 */
[[nodiscard]] int genl_open_socket(uint32_t mcgrp_id);

/*
 * Encode HANDSHAKE_CMD_ACCEPT requesting HANDSHAKE_HANDLER_CLASS_TLSHD.
 * Returns encoded byte length, or 0 if `cap` is too small.
 */
[[nodiscard]] size_t genl_encode_accept(size_t cap, uint8_t *restrict buf, uint16_t family_id,
                                        uint32_t seq);

/*
 * Encode HANDSHAKE_CMD_DONE.
 * `positive_errno`: 0 on success, or positive errno in 1..4095 (e.g. EACCES, ENOKEY, ETIMEDOUT).
 * `remote_auth`: 0 to omit HANDSHAKE_A_DONE_REMOTE_AUTH, or non-zero key serial.
 * `want_ack`: if true, sets NLM_F_ACK; if false, kernel replies only on error.
 * Returns encoded byte length, or 0 on invalid status / insufficient buffer.
 */
[[nodiscard]] size_t genl_encode_done(size_t cap, uint8_t *restrict buf, uint16_t family_id,
                                      uint32_t seq, int32_t sockfd, uint32_t positive_errno,
                                      uint32_t remote_auth, bool want_ack);

/*
 * Parse one netlink message frame received from the kernel handshake family.
 * Strictly validates every nlmsghdr, genlmsghdr, and nested nlattr length.
 * Returns 0 on success or negative errno (-EBADMSG / -EINVAL).
 */
[[nodiscard]] int genl_parse_message(size_t len, const uint8_t *restrict buf,
                                     uint16_t handshake_family_id,
                                     struct GenlParsedMsg out[restrict static 1]);

#endif /* KETTLES_GENL_H */

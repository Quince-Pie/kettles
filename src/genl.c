#include "genl.h"

#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdckdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

constexpr uint32_t MAX_LINUX_ERRNO = 4095U;

[[nodiscard]] static inline size_t nla_align4(size_t n) KTLS_UNSEQUENCED
{
    return (n + 3U) & ~((size_t)3U);
}

[[nodiscard]] static size_t put_nla(uint8_t *buf, size_t cap, size_t off, uint16_t type,
                                    const void *data, size_t data_len)
{
    size_t hdr_plus_data = 0;
    size_t aligned = 0;
    size_t next = 0;
    if (ckd_add(&hdr_plus_data, sizeof(struct nlattr), data_len)) {
        return 0;
    }
    if (hdr_plus_data > UINT16_MAX) {
        return 0;
    }
    aligned = nla_align4(hdr_plus_data);
    if (ckd_add(&next, off, aligned) || next > cap) {
        return 0;
    }

    struct nlattr attr = {
        .nla_len = (uint16_t)hdr_plus_data,
        .nla_type = type,
    };
    memcpy(buf + off, &attr, sizeof(attr));
    if (data_len > 0) {
        memcpy(buf + off + sizeof(attr), data, data_len);
    }
    size_t pad = aligned - hdr_plus_data;
    if (pad > 0) {
        memset(buf + off + hdr_plus_data, 0, pad);
    }
    return next;
}

static void parse_ctrl_mcast_groups(const uint8_t *data, size_t len, uint32_t *out_mcgrp_id,
                                    bool *found)
{
    size_t pos = 0;
    while (pos + sizeof(struct nlattr) <= len) {
        struct nlattr grp_attr = {};
        memcpy(&grp_attr, data + pos, sizeof(grp_attr));
        if (grp_attr.nla_len < sizeof(struct nlattr) || pos + grp_attr.nla_len > len) {
            break;
        }

        const uint8_t *inner = data + pos + sizeof(struct nlattr);
        size_t inner_len = grp_attr.nla_len - sizeof(struct nlattr);
        size_t ipos = 0;
        const char *name = nullptr;
        size_t name_len = 0;
        uint32_t id = 0;
        bool has_id = false;

        while (ipos + sizeof(struct nlattr) <= inner_len) {
            struct nlattr a = {};
            memcpy(&a, inner + ipos, sizeof(a));
            if (a.nla_len < sizeof(struct nlattr) || ipos + a.nla_len > inner_len) {
                break;
            }
            const uint8_t *payload = inner + ipos + sizeof(struct nlattr);
            size_t plen = a.nla_len - sizeof(struct nlattr);
            uint16_t atype = (uint16_t)(a.nla_type & NLA_TYPE_MASK);
            if (atype == CTRL_ATTR_MCAST_GRP_NAME && plen > 0) {
                name = (const char *)payload;
                name_len = plen;
            } else if (atype == CTRL_ATTR_MCAST_GRP_ID && plen == sizeof(uint32_t)) {
                memcpy(&id, payload, sizeof(id));
                has_id = true;
            }
            size_t step = nla_align4(a.nla_len);
            if (step == 0 || ipos + step > inner_len) {
                break;
            }
            ipos += step;
        }

        if (name != nullptr && has_id && name_len >= sizeof(K618_HANDSHAKE_MCGRP_TLSHD) &&
            memcmp(name, K618_HANDSHAKE_MCGRP_TLSHD, sizeof(K618_HANDSHAKE_MCGRP_TLSHD)) == 0) {
            *out_mcgrp_id = id;
            *found = true;
            return;
        }

        size_t step = nla_align4(grp_attr.nla_len);
        if (step == 0 || pos + step > len) {
            break;
        }
        pos += step;
    }
}

int genl_resolve_handshake_family(struct GenlHandshakeFamily out[restrict static 1])
{
    *out = (struct GenlHandshakeFamily){};

    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) {
        return -errno;
    }

    struct sockaddr_nl local = {
        .nl_family = AF_NETLINK,
    };
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    struct sockaddr_nl kern = {
        .nl_family = AF_NETLINK,
        .nl_pid = 0,
        .nl_groups = 0,
    };
    if (connect(fd, (struct sockaddr *)&kern, sizeof(kern)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    uint8_t req[256] = {};
    struct nlmsghdr nlh = {
        .nlmsg_type = GENL_ID_CTRL,
        .nlmsg_flags = NLM_F_REQUEST,
        .nlmsg_seq = 1,
        .nlmsg_pid = 0,
    };
    struct genlmsghdr gh = {
        .cmd = CTRL_CMD_GETFAMILY,
        .version = 1,
    };

    size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    off = put_nla(req, sizeof(req), off, CTRL_ATTR_FAMILY_NAME, K618_HANDSHAKE_FAMILY_NAME,
                  sizeof(K618_HANDSHAKE_FAMILY_NAME));
    if (off == 0) {
        close(fd);
        return -EMSGSIZE;
    }
    nlh.nlmsg_len = (uint32_t)off;
    memcpy(req, &nlh, sizeof(nlh));
    memcpy(req + NLMSG_HDRLEN, &gh, sizeof(gh));

    ssize_t sent = send(fd, req, off, 0);
    if (sent < 0 || (size_t)sent != off) {
        int err = sent < 0 ? -errno : -EIO;
        close(fd);
        return err;
    }

    uint8_t resp[4096] = {};
    ssize_t rlen = recv(fd, resp, sizeof(resp), 0);
    int rerr = errno;
    close(fd);
    if (rlen < 0) {
        return -rerr;
    }
    size_t len = (size_t)rlen;
    if (len < NLMSG_HDRLEN) {
        return -EBADMSG;
    }

    struct nlmsghdr rnlh = {};
    memcpy(&rnlh, resp, sizeof(rnlh));
    if (rnlh.nlmsg_len < NLMSG_HDRLEN || rnlh.nlmsg_len > len) {
        return -EBADMSG;
    }
    if (rnlh.nlmsg_type == NLMSG_ERROR) {
        if (rnlh.nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
            return -EBADMSG;
        }
        struct nlmsgerr nlerr = {};
        memcpy(&nlerr, resp + NLMSG_HDRLEN, sizeof(nlerr));
        return nlerr.error != 0 ? nlerr.error : -EIO;
    }
    if (rnlh.nlmsg_type != GENL_ID_CTRL || rnlh.nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN) {
        return -EBADMSG;
    }

    const uint8_t *attrs = resp + NLMSG_HDRLEN + GENL_HDRLEN;
    size_t attrs_len = rnlh.nlmsg_len - (NLMSG_HDRLEN + GENL_HDRLEN);
    size_t pos = 0;
    bool has_fid = false;
    bool has_mcgrp = false;

    while (pos + sizeof(struct nlattr) <= attrs_len) {
        struct nlattr a = {};
        memcpy(&a, attrs + pos, sizeof(a));
        if (a.nla_len < sizeof(struct nlattr) || pos + a.nla_len > attrs_len) {
            break;
        }
        const uint8_t *payload = attrs + pos + sizeof(struct nlattr);
        size_t plen = a.nla_len - sizeof(struct nlattr);
        uint16_t atype = (uint16_t)(a.nla_type & NLA_TYPE_MASK);

        if (atype == CTRL_ATTR_FAMILY_ID && plen == sizeof(uint16_t)) {
            memcpy(&out->family_id, payload, sizeof(uint16_t));
            has_fid = true;
        } else if (atype == CTRL_ATTR_MCAST_GROUPS) {
            parse_ctrl_mcast_groups(payload, plen, &out->tlshd_mcgrp_id, &has_mcgrp);
        }

        size_t step = nla_align4(a.nla_len);
        if (step == 0 || pos + step > attrs_len) {
            break;
        }
        pos += step;
    }

    if (!has_fid || !has_mcgrp) {
        return -ENOENT;
    }
    return 0;
}

int genl_open_socket(uint32_t mcgrp_id)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_GENERIC);
    if (fd < 0) {
        return -errno;
    }

    int one = 1;
    (void)setsockopt(fd, SOL_NETLINK, NETLINK_CAP_ACK, &one, sizeof(one));
    (void)setsockopt(fd, SOL_NETLINK, NETLINK_NO_ENOBUFS, &one, sizeof(one));

    int rcvbuf = 256 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_nl local = {
        .nl_family = AF_NETLINK,
    };
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    /* Connect to kernel (nl_pid = 0) so non-kernel unicast spoofing is rejected. */
    struct sockaddr_nl kern = {
        .nl_family = AF_NETLINK,
        .nl_pid = 0,
        .nl_groups = 0,
    };
    if (connect(fd, (struct sockaddr *)&kern, sizeof(kern)) < 0) {
        int err = -errno;
        close(fd);
        return err;
    }

    if (mcgrp_id != 0) {
        int grp = (int)mcgrp_id;
        if (setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, &grp, sizeof(grp)) < 0) {
            int err = -errno;
            close(fd);
            return err;
        }
    }

    return fd;
}

struct GenlAcceptWire {
    struct nlmsghdr nlh;
    struct genlmsghdr gh;
    struct nlattr a_class;
    uint32_t hclass;
};
static_assert(sizeof(struct GenlAcceptWire) == NLMSG_HDRLEN + GENL_HDRLEN + 8U);

struct GenlDoneBaseWire {
    struct nlmsghdr nlh;
    struct genlmsghdr gh;
    struct nlattr a_status;
    uint32_t status;
    struct nlattr a_sockfd;
    int32_t sockfd;
};
static_assert(sizeof(struct GenlDoneBaseWire) == NLMSG_HDRLEN + GENL_HDRLEN + 16U);

struct GenlDoneAuthTail {
    struct nlattr a_auth;
    uint32_t remote_auth;
};
static_assert(sizeof(struct GenlDoneAuthTail) == 8U);

size_t genl_encode_accept(size_t cap, uint8_t *restrict buf, uint16_t family_id, uint32_t seq)
{
    if (__builtin_expect(cap < sizeof(struct GenlAcceptWire), 0)) {
        return 0;
    }

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const uint64_t w0 = (uint64_t)sizeof(struct GenlAcceptWire) | ((uint64_t)family_id << 32) |
                        ((uint64_t)NLM_F_REQUEST << 48);
    const uint64_t w1 = (uint64_t)seq;
    constexpr uint64_t w2 = (uint64_t)HS_CMD_ACCEPT |
                            ((uint64_t)K618_HANDSHAKE_FAMILY_VERSION << 8) | (8ULL << 32) |
                            ((uint64_t)HS_A_ACCEPT_HANDLER_CLASS << 48);
    constexpr uint32_t w3 = HS_HANDLER_CLASS_TLSHD;
    memcpy(buf + 0, &w0, 8);
    memcpy(buf + 8, &w1, 8);
    memcpy(buf + 16, &w2, 8);
    memcpy(buf + 24, &w3, 4);
#else
    struct GenlAcceptWire msg = {
        .nlh =
            {
                .nlmsg_len = (uint32_t)sizeof(struct GenlAcceptWire),
                .nlmsg_type = family_id,
                .nlmsg_flags = NLM_F_REQUEST,
                .nlmsg_seq = seq,
                .nlmsg_pid = 0,
            },
        .gh =
            {
                .cmd = HS_CMD_ACCEPT,
                .version = K618_HANDSHAKE_FAMILY_VERSION,
                .reserved = 0,
            },
        .a_class =
            {
                .nla_len = 8U,
                .nla_type = HS_A_ACCEPT_HANDLER_CLASS,
            },
        .hclass = HS_HANDLER_CLASS_TLSHD,
    };
    memcpy(buf, &msg, sizeof(msg));
#endif
    return sizeof(struct GenlAcceptWire);
}

size_t genl_encode_done(size_t cap, uint8_t *restrict buf, uint16_t family_id, uint32_t seq,
                        int32_t sockfd, uint32_t positive_errno, uint32_t remote_auth,
                        bool want_ack)
{
    const bool has_auth = (remote_auth != 0U);
    const size_t total = has_auth
                             ? (sizeof(struct GenlDoneBaseWire) + sizeof(struct GenlDoneAuthTail))
                             : sizeof(struct GenlDoneBaseWire);
    if (__builtin_expect(positive_errno > MAX_LINUX_ERRNO || cap < total, 0)) {
        return 0;
    }

    const uint16_t flags = (uint16_t)(NLM_F_REQUEST | (want_ack ? NLM_F_ACK : 0U));
#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    const uint64_t w0 = (uint64_t)total | ((uint64_t)family_id << 32) | ((uint64_t)flags << 48);
    const uint64_t w1 = (uint64_t)seq;
    constexpr uint64_t w2 = (uint64_t)HS_CMD_DONE | ((uint64_t)K618_HANDSHAKE_FAMILY_VERSION << 8) |
                            (8ULL << 32) | ((uint64_t)HS_A_DONE_STATUS << 48);
    const uint64_t w3 =
        (uint64_t)positive_errno | (8ULL << 32) | ((uint64_t)HS_A_DONE_SOCKFD << 48);
    memcpy(buf + 0, &w0, 8);
    memcpy(buf + 8, &w1, 8);
    memcpy(buf + 16, &w2, 8);
    memcpy(buf + 24, &w3, 8);
    if (has_auth) {
        const uint64_t w4 =
            (uint64_t)(uint32_t)sockfd | (8ULL << 32) | ((uint64_t)HS_A_DONE_REMOTE_AUTH << 48);
        memcpy(buf + 32, &w4, 8);
        memcpy(buf + 40, &remote_auth, 4);
    } else {
        memcpy(buf + 32, &sockfd, 4);
    }
#else
    struct GenlDoneBaseWire base = {
        .nlh =
            {
                .nlmsg_len = (uint32_t)total,
                .nlmsg_type = family_id,
                .nlmsg_flags = flags,
                .nlmsg_seq = seq,
                .nlmsg_pid = 0,
            },
        .gh =
            {
                .cmd = HS_CMD_DONE,
                .version = K618_HANDSHAKE_FAMILY_VERSION,
                .reserved = 0,
            },
        .a_status =
            {
                .nla_len = 8U,
                .nla_type = HS_A_DONE_STATUS,
            },
        .status = positive_errno,
        .a_sockfd =
            {
                .nla_len = 8U,
                .nla_type = HS_A_DONE_SOCKFD,
            },
        .sockfd = sockfd,
    };
    memcpy(buf, &base, sizeof(base));
    if (has_auth) {
        struct GenlDoneAuthTail tail = {
            .a_auth =
                {
                    .nla_len = 8U,
                    .nla_type = HS_A_DONE_REMOTE_AUTH,
                },
            .remote_auth = remote_auth,
        };
        memcpy(buf + sizeof(base), &tail, sizeof(tail));
    }
#endif
    return total;
}

static void parse_x509_nested(const uint8_t *data, size_t len, struct GenlAcceptInfo *info)
{
    const uint8_t *cur = data;
    const uint8_t *end = data + len;
    while ((size_t)(end - cur) >= sizeof(struct nlattr)) {
        struct nlattr a;
        memcpy(&a, cur, sizeof(a));
        if (a.nla_len < sizeof(struct nlattr) || (size_t)(end - cur) < a.nla_len) {
            break;
        }
        const uint8_t *payload = cur + sizeof(struct nlattr);
        size_t plen = (size_t)a.nla_len - sizeof(struct nlattr);
        uint16_t atype = (uint16_t)(a.nla_type & NLA_TYPE_MASK);

        if (plen == sizeof(int32_t)) {
            if (atype == HS_A_X509_CERT) {
                memcpy(&info->cert_serial, payload, sizeof(int32_t));
                info->has_cert = true;
            } else if (atype == HS_A_X509_PRIVKEY) {
                memcpy(&info->privkey_serial, payload, sizeof(int32_t));
                info->has_cert = true;
            }
        }

        size_t step = nla_align4(a.nla_len);
        if ((size_t)(end - cur) < step) {
            break;
        }
        cur += step;
    }
}

int genl_parse_message(size_t len, const uint8_t *restrict buf, uint16_t handshake_family_id,
                       struct GenlParsedMsg out[restrict static 1])
{
    if (__builtin_expect(len < NLMSG_HDRLEN, 0)) {
        out->kind = GENL_MSG_UNKNOWN;
        out->accept.sockfd = -1;
        return -EBADMSG;
    }

    struct nlmsghdr nlh;
    memcpy(&nlh, buf, sizeof(nlh));
    if (__builtin_expect(nlh.nlmsg_len < NLMSG_HDRLEN || nlh.nlmsg_len > len, 0)) {
        out->kind = GENL_MSG_UNKNOWN;
        out->accept.sockfd = -1;
        return -EBADMSG;
    }
    out->seq = nlh.nlmsg_seq;

    if (__builtin_expect(nlh.nlmsg_type != handshake_family_id, 0)) {
        if (nlh.nlmsg_type == NLMSG_ERROR) {
            if (nlh.nlmsg_len < NLMSG_HDRLEN + sizeof(struct nlmsgerr)) {
                out->kind = GENL_MSG_UNKNOWN;
                return -EBADMSG;
            }
            struct nlmsgerr nlerr;
            memcpy(&nlerr, buf + NLMSG_HDRLEN, sizeof(nlerr));
            out->kind = GENL_MSG_ERROR;
            out->error = nlerr.error;
            return 0;
        }
        if (nlh.nlmsg_type == NLMSG_NOOP || nlh.nlmsg_type == NLMSG_DONE) {
            out->kind = GENL_MSG_NOOP;
            return 0;
        }
        out->kind = GENL_MSG_UNKNOWN;
        return 0;
    }

    if (__builtin_expect(nlh.nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN, 0)) {
        out->kind = GENL_MSG_UNKNOWN;
        return -EBADMSG;
    }

    struct genlmsghdr gh;
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));

    const uint8_t *cur = buf + NLMSG_HDRLEN + GENL_HDRLEN;
    size_t rem = (size_t)nlh.nlmsg_len - (NLMSG_HDRLEN + GENL_HDRLEN);

    if (gh.cmd == HS_CMD_ACCEPT) {
        out->kind = GENL_MSG_ACCEPT_REPLY;
        out->error = 0;
        out->ready_handler_class = 0;
        out->accept.sockfd = -1;
        out->accept.msg_type = (enum HandshakeMsgType)0;
        out->accept.timeout_ms = 0;
        out->accept.auth_mode = (enum HandshakeAuthMode)0;
        out->accept.num_peerids = 0;
        out->accept.cert_serial = 0;
        out->accept.privkey_serial = 0;
        out->accept.keyring_serial = 0;
        out->accept.has_cert = false;
        out->accept.has_peername = false;
        out->accept.peername[0] = '\0';

        while (rem >= sizeof(struct nlattr)) {
            struct nlattr a;
            memcpy(&a, cur, sizeof(a));
            const size_t nla_len = a.nla_len;
            if (__builtin_expect(nla_len < sizeof(struct nlattr) || rem < nla_len, 0)) {
                return -EBADMSG;
            }
            const uint8_t *payload = cur + sizeof(struct nlattr);
            const size_t plen = nla_len - sizeof(struct nlattr);
            const uint16_t atype = (uint16_t)(a.nla_type & NLA_TYPE_MASK);

            if (atype == HS_A_ACCEPT_SOCKFD) {
                if (__builtin_expect(plen != sizeof(int32_t), 0)) {
                    return -EBADMSG;
                }
                memcpy(&out->accept.sockfd, payload, sizeof(int32_t));
            } else if (atype == HS_A_ACCEPT_MESSAGE_TYPE) {
                if (__builtin_expect(plen != sizeof(uint32_t), 0)) {
                    return -EBADMSG;
                }
                uint32_t v;
                memcpy(&v, payload, sizeof(v));
                out->accept.msg_type = (enum HandshakeMsgType)v;
            } else if (atype == HS_A_ACCEPT_TIMEOUT) {
                if (__builtin_expect(plen != sizeof(uint32_t), 0)) {
                    return -EBADMSG;
                }
                memcpy(&out->accept.timeout_ms, payload, sizeof(uint32_t));
            } else if (atype == HS_A_ACCEPT_AUTH_MODE) {
                if (__builtin_expect(plen != sizeof(uint32_t), 0)) {
                    return -EBADMSG;
                }
                uint32_t v;
                memcpy(&v, payload, sizeof(v));
                out->accept.auth_mode = (enum HandshakeAuthMode)v;
            } else if (atype == HS_A_ACCEPT_PEERNAME) {
                if (plen > 0) {
                    size_t copy_len = plen < GENL_MAX_PEERNAME ? plen : (GENL_MAX_PEERNAME - 1U);
                    memcpy(out->accept.peername, payload, copy_len);
                    out->accept.peername[copy_len] = '\0';
                    out->accept.has_peername = true;
                }
            } else if (atype == HS_A_ACCEPT_PEER_IDENTITY) {
                if (__builtin_expect(plen != sizeof(uint32_t), 0)) {
                    return -EBADMSG;
                }
                if (out->accept.num_peerids < GENL_MAX_PEERIDS) {
                    memcpy(&out->accept.peerids[out->accept.num_peerids], payload,
                           sizeof(uint32_t));
                    out->accept.num_peerids++;
                }
            } else if (atype == HS_A_ACCEPT_CERTIFICATE) {
                parse_x509_nested(payload, plen, &out->accept);
            } else if (atype == HS_A_ACCEPT_KEYRING) {
                if (__builtin_expect(plen != sizeof(uint32_t), 0)) {
                    return -EBADMSG;
                }
                memcpy(&out->accept.keyring_serial, payload, sizeof(uint32_t));
            }

            const size_t step = nla_align4(nla_len);
            if (rem <= step) {
                break;
            }
            cur += step;
            rem -= step;
        }
        return out->accept.sockfd >= 0 ? 0 : -EBADMSG;
    }

    if (gh.cmd == HS_CMD_READY) {
        out->kind = GENL_MSG_READY;
        out->error = 0;
        out->ready_handler_class = 0;
        if (__builtin_expect(rem == 8U, 1)) {
            struct nlattr a;
            memcpy(&a, cur, sizeof(a));
            if (__builtin_expect(a.nla_len == 8U && (uint16_t)(a.nla_type & NLA_TYPE_MASK) ==
                                                        HS_A_ACCEPT_HANDLER_CLASS,
                                 1)) {
                memcpy(&out->ready_handler_class, cur + sizeof(struct nlattr), sizeof(uint32_t));
                return 0;
            }
            if (a.nla_len < sizeof(struct nlattr) || a.nla_len > 8U) {
                return -EBADMSG;
            }
        }
        while (rem >= sizeof(struct nlattr)) {
            struct nlattr a;
            memcpy(&a, cur, sizeof(a));
            if (__builtin_expect(a.nla_len < sizeof(struct nlattr) || rem < a.nla_len, 0)) {
                return -EBADMSG;
            }
            if ((uint16_t)(a.nla_type & NLA_TYPE_MASK) == HS_A_ACCEPT_HANDLER_CLASS &&
                a.nla_len == sizeof(struct nlattr) + sizeof(uint32_t)) {
                memcpy(&out->ready_handler_class, cur + sizeof(struct nlattr), sizeof(uint32_t));
            }
            size_t step = nla_align4(a.nla_len);
            if (rem <= step) {
                break;
            }
            cur += step;
            rem -= step;
        }
        return 0;
    }

    out->kind = GENL_MSG_UNKNOWN;
    return 0;
}

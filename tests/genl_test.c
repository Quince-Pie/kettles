/*
 * Unit tests for zero-libnl Generic Netlink handshake codec & keyring helpers.
 * Tests exact Linux 6.18 attribute encoding, nested X.509 cert/privkey parsing,
 * multi-attr PEER_IDENTITY parsing, positive errno status bounds, and malformed
 * frame rejection.
 */
#include "genl.h"
#include "keyring.h"

#include "test_check.h"
#include <errno.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <stdio.h>
#include <string.h>

static size_t append_attr(uint8_t *buf, size_t off, uint16_t type, const void *val, size_t len)
{
    struct nlattr a = {.nla_len = (uint16_t)(sizeof(struct nlattr) + len), .nla_type = type};
    memcpy(buf + off, &a, sizeof(a));
    memcpy(buf + off + sizeof(a), val, len);
    return off + ((sizeof(a) + len + 3U) & ~((size_t)3U));
}

static void test_encode_accept_and_done(void)
{
    uint8_t buf[256] = {};
    size_t alen = genl_encode_accept(sizeof(buf), buf, 42, 7);
    CHECK(alen == NLMSG_HDRLEN + GENL_HDRLEN + 8U);

    struct nlmsghdr nlh = {};
    struct genlmsghdr gh = {};
    memcpy(&nlh, buf, sizeof(nlh));
    memcpy(&gh, buf + NLMSG_HDRLEN, sizeof(gh));
    CHECK(nlh.nlmsg_len == alen);
    CHECK(nlh.nlmsg_type == 42);
    CHECK(nlh.nlmsg_seq == 7);
    CHECK(gh.cmd == HS_CMD_ACCEPT);
    CHECK(gh.version == K618_HANDSHAKE_FAMILY_VERSION);

    /* DONE with positive errno (EACCES) and remote_auth */
    size_t dlen = genl_encode_done(sizeof(buf), buf, 42, 9, 17, EACCES, 9999, true);
    CHECK(dlen > NLMSG_HDRLEN + GENL_HDRLEN);

    /* Reject invalid negative errno cast to u32 (> MAX_ERRNO 4095) */
    CHECK(genl_encode_done(sizeof(buf), buf, 42, 9, 17, (uint32_t)(-EACCES), 0, false) == 0);
}

static void test_parse_ready_and_accept_reply(void)
{
    uint8_t frame[512] = {};
    uint16_t fid = 31;

    /* 1. HANDSHAKE_CMD_READY */
    size_t off = NLMSG_HDRLEN + GENL_HDRLEN;
    uint32_t cls = HS_HANDLER_CLASS_TLSHD;
    off = append_attr(frame, off, HS_A_ACCEPT_HANDLER_CLASS, &cls, sizeof(cls));
    struct nlmsghdr nlh = {.nlmsg_len = (uint32_t)off, .nlmsg_type = fid, .nlmsg_seq = 0};
    struct genlmsghdr gh = {.cmd = HS_CMD_READY, .version = 1};
    memcpy(frame, &nlh, sizeof(nlh));
    memcpy(frame + NLMSG_HDRLEN, &gh, sizeof(gh));

    struct GenlParsedMsg parsed = {};
    CHECK(genl_parse_message(off, frame, fid, &parsed) == 0);
    CHECK(parsed.kind == GENL_MSG_READY);
    CHECK(parsed.ready_handler_class == HS_HANDLER_CLASS_TLSHD);

    /* 2. HANDSHAKE_CMD_ACCEPT reply with nested CERTIFICATE + PEERNAME + multi-attr PEER_IDENTITY
     */
    memset(frame, 0, sizeof(frame));
    off = NLMSG_HDRLEN + GENL_HDRLEN;
    int32_t fd = 12;
    uint32_t mtype = HS_MSG_TYPE_CLIENTHELLO;
    uint32_t timeout = 8000;
    uint32_t auth = HS_AUTH_X509;
    uint32_t pid1 = 101;
    uint32_t pid2 = 202;
    const char *peer = "nfs4.internal.example";
    off = append_attr(frame, off, HS_A_ACCEPT_SOCKFD, &fd, sizeof(fd));
    off = append_attr(frame, off, HS_A_ACCEPT_MESSAGE_TYPE, &mtype, sizeof(mtype));
    off = append_attr(frame, off, HS_A_ACCEPT_TIMEOUT, &timeout, sizeof(timeout));
    off = append_attr(frame, off, HS_A_ACCEPT_AUTH_MODE, &auth, sizeof(auth));
    off = append_attr(frame, off, HS_A_ACCEPT_PEER_IDENTITY, &pid1, sizeof(pid1));
    off = append_attr(frame, off, HS_A_ACCEPT_PEER_IDENTITY, &pid2, sizeof(pid2));
    off = append_attr(frame, off, HS_A_ACCEPT_PEERNAME, peer, strlen(peer) + 1U);

    uint8_t nested[64] = {};
    size_t noff = 0;
    int32_t cser = 555;
    int32_t kser = 666;
    noff = append_attr(nested, noff, HS_A_X509_CERT, &cser, sizeof(cser));
    noff = append_attr(nested, noff, HS_A_X509_PRIVKEY, &kser, sizeof(kser));
    off = append_attr(frame, off, (uint16_t)(HS_A_ACCEPT_CERTIFICATE | NLA_F_NESTED), nested, noff);

    nlh = (struct nlmsghdr){.nlmsg_len = (uint32_t)off, .nlmsg_type = fid, .nlmsg_seq = 42};
    gh = (struct genlmsghdr){.cmd = HS_CMD_ACCEPT, .version = 1};
    memcpy(frame, &nlh, sizeof(nlh));
    memcpy(frame + NLMSG_HDRLEN, &gh, sizeof(gh));

    CHECK(genl_parse_message(off, frame, fid, &parsed) == 0);
    CHECK(parsed.kind == GENL_MSG_ACCEPT_REPLY);
    CHECK(parsed.seq == 42);
    CHECK(parsed.accept.sockfd == 12);
    CHECK(parsed.accept.msg_type == HS_MSG_TYPE_CLIENTHELLO);
    CHECK(parsed.accept.timeout_ms == 8000);
    CHECK(parsed.accept.auth_mode == HS_AUTH_X509);
    CHECK(parsed.accept.num_peerids == 2);
    CHECK(parsed.accept.peerids[0] == 101 && parsed.accept.peerids[1] == 202);
    CHECK(parsed.accept.has_cert);
    CHECK(parsed.accept.cert_serial == 555 && parsed.accept.privkey_serial == 666);
    CHECK(parsed.accept.has_peername && strcmp(parsed.accept.peername, peer) == 0);

    /* 3. Truncated / malformed frames rejected safely */
    CHECK(genl_parse_message(8, frame, fid, &parsed) < 0);
    nlh.nlmsg_len = 9999;
    memcpy(frame, &nlh, sizeof(nlh));
    CHECK(genl_parse_message(off, frame, fid, &parsed) < 0);
}

static void test_keyring_pem_conversion(void)
{
    static constexpr uint8_t der[6] = {0x30, 0x82, 0x01, 0x02, 0x03, 0x04};
    char pem[256] = {};
    size_t pem_len = 0;
    CHECK(keyring_key_to_pem(sizeof(der), der, "CERTIFICATE", sizeof(pem), pem, &pem_len) == 0);
    CHECK(strstr(pem, "-----BEGIN CERTIFICATE-----\n") == pem);
    CHECK(strstr(pem, "MIIBAgME\n") != nullptr);
    CHECK(strstr(pem, "-----END CERTIFICATE-----\n") != nullptr);

    /* Existing PEM passes through unchanged */
    char pem2[256] = {};
    size_t pem2_len = 0;
    CHECK(keyring_key_to_pem(pem_len, (const uint8_t *)pem, "CERTIFICATE", sizeof(pem2), pem2,
                             &pem2_len) == 0);
    CHECK(pem2_len == pem_len && memcmp(pem, pem2, pem_len) == 0);
}

int main(void)
{
    test_encode_accept_and_done();
    test_parse_ready_and_accept_reply();
    test_keyring_pem_conversion();
    printf("genl_test: PASS\n");
    return 0;
}

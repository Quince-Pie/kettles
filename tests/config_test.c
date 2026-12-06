/*
 * Unit test for kettles native INI configuration parser:
 *   - Verifies [debug], [client], [server], and [engine] sections parse cleanly
 *   - Verifies legacy [authenticate.client] / [authenticate.server] sections are ignored
 */
#include "config.h"

#include "test_check.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void)
{
    char tmpl[] = "/tmp/kettles_cfg_XXXXXX";
    int fd = mkstemp(tmpl);
    CHECK(fd >= 0);

    FILE *fp = fdopen(fd, "w");
    CHECK(fp != nullptr);
    fputs("[debug]\n"
          "loglevel = 2\n"
          "\n"
          "[authenticate.client]\n"
          "x509.truststore = /should/be/ignored/ca.pem\n"
          "x509.certificate = /should/be/ignored/client.pem\n"
          "x509.private_key = /should/be/ignored/client.key\n"
          "\n"
          "[authenticate.server]\n"
          "x509.truststore = /should/be/ignored/sca.pem\n"
          "x509.certificate = /should/be/ignored/server.pem\n"
          "x509.private_key = /should/be/ignored/server.key\n"
          "\n"
          "[client]\n"
          "x509.truststore = /etc/kettles/ca.pem\n"
          "x509.certificate = /etc/kettles/client.pem\n"
          "x509.private_key = /run/secrets/client.key\n"
          "\n"
          "[server]\n"
          "x509.truststore = /etc/kettles/ca.pem\n"
          "x509.certificate = /etc/kettles/server.pem\n"
          "x509.private_key = /run/secrets/server.key\n"
          "\n"
          "[engine]\n"
          "expect_no_pad = true\n"
          "max_conns = 64\n"
          "timeout_ms = 5000\n",
          fp);
    CHECK(fclose(fp) == 0);

    struct KettlesConfig cfg = {};
    kettles_config_init_defaults(&cfg);
    CHECK(kettles_config_load_file(tmpl, &cfg) == 0);
    CHECK(cfg.log_level == 2U);
    CHECK(strcmp(cfg.client_truststore, "/etc/kettles/ca.pem") == 0);
    CHECK(strcmp(cfg.client_cert, "/etc/kettles/client.pem") == 0);
    CHECK(strcmp(cfg.client_privkey, "/run/secrets/client.key") == 0);
    CHECK(strcmp(cfg.server_truststore, "/etc/kettles/ca.pem") == 0);
    CHECK(strcmp(cfg.server_cert, "/etc/kettles/server.pem") == 0);
    CHECK(strcmp(cfg.server_privkey, "/run/secrets/server.key") == 0);
    CHECK(cfg.expect_no_pad);
    CHECK(cfg.max_conns == 64U);
    CHECK(cfg.default_timeout_ms == 5000U);

    /* Now verify a file containing ONLY [authenticate.client] leaves client fields empty. */
    fp = fopen(tmpl, "w");
    CHECK(fp != nullptr);
    fputs("[authenticate.client]\n"
          "x509.truststore = /legacy/ca.pem\n"
          "[authenticate.server]\n"
          "x509.certificate = /legacy/server.pem\n",
          fp);
    CHECK(fclose(fp) == 0);

    kettles_config_init_defaults(&cfg);
    CHECK(kettles_config_load_file(tmpl, &cfg) == 0);
    CHECK(cfg.client_truststore[0] == '\0');
    CHECK(cfg.server_cert[0] == '\0');

    (void)unlink(tmpl);
    printf("config_test: PASS\n");
    return 0;
}

/* Host self-check: the VIDAA login against values captured from the VIDAA app (pyvidaa's
 * reference), PEM decoding of blocks that lost their line breaks, and the key map.
 *   gcc -I<bearssl>/inc -Icommon hisense-vidaa/test_hisense_vidaa.c <host-libbearssl.a> -o /tmp/t && /tmp/t
 */
#include <assert.h>
#define main vidaa_main
#include "hisense_vidaa.c"
#undef main

static void check_str(const char *what, const char *got, const char *want) {
    if (strcmp(got, want) != 0) {
        fprintf(stderr, "%s: '%s', want '%s'\n", what, got, want);
        assert(0);
    }
}

int main(void) {
    char client[160], user[64], pass[40];

    /* logcat of the VIDAA app: uuid 56:b8:88:4e:f7:19 at 1766974704 (modern login) */
    make_login("56:b8:88:4e:f7:19", M_MODERN, 1766974704, client, sizeof(client), user, sizeof(user), pass, sizeof(pass));
    check_str("client", client, "56:b8:88:4e:f7:19$his$256DBF_vidaacommon_001");
    check_str("user", user, "his$6239759786168176024");
    check_str("password", pass, "C3BA44782E18ABF4892AC44D79A622D2");

    /* legacy: the time itself as the user name */
    make_login("56:b8:88:4e:f7:19", M_LEGACY, 1766974704, client, sizeof(client), user, sizeof(user), pass, sizeof(pass));
    check_str("legacy user", user, "his$1766974704");

    /* PEM with its line breaks turned into spaces, and with none at all */
    static const char pem_spaces[] =
        "-----BEGIN CERTIFICATE----- TWFu IGlz IGRp c3Rp bmd1 aXNo ZWQ= -----END CERTIFICATE-----";
    static const char pem_flat[] =
        "-----BEGIN RSA PRIVATE KEY-----TWFuIGlzIGRpc3Rpbmd1aXNoZWQ=-----END RSA PRIVATE KEY-----";
    unsigned char der[64];
    char label[64];
    int n = pem_der(pem_spaces, "CERTIFICATE", der, sizeof(der), label, sizeof(label));
    assert(n == 20 && memcmp(der, "Man is distinguished", 20) == 0);
    n = pem_der(pem_flat, "PRIVATE KEY", der, sizeof(der), label, sizeof(label));
    assert(n == 20);
    check_str("key label", label, "RSA PRIVATE KEY");
    assert(pem_der(pem_flat, "CERTIFICATE", der, sizeof(der), label, sizeof(label)) < 0);
    static const char pem_enc[] = "-----BEGIN ENCRYPTED PRIVATE KEY-----AAAA-----END ENCRYPTED PRIVATE KEY-----";
    assert(pem_der(pem_enc, "PRIVATE KEY", der, sizeof(der), label, sizeof(label)) < 0);

    /* and back to PEM text, 64 characters a line */
    char text[256];
    pem_text("CERTIFICATE", (const unsigned char *)"Man is distinguished", 20, text, sizeof(text));
    check_str("pem", text, "-----BEGIN CERTIFICATE-----\nTWFuIGlzIGRpc3Rpbmd1aXNoZWQ=\n-----END CERTIFICATE-----\n");

    assert(strcmp(lookup(s_keys, "DirectionUp"), "KEY_UP") == 0);
    assert(strcmp(lookup(s_keys, "back"), "KEY_RETURNS") == 0);
    assert(strcmp(lookup(s_keys, "Rewind"), "KEY_BACK") == 0);
    assert(strcmp(lookup(s_inputs, "HDMI 3"), "HDMI3") == 0);
    assert(repeats("KEY_VOLUMEUP") && !repeats("KEY_OK"));

    printf("hisense-vidaa self-check passed\n");
    return 0;
}

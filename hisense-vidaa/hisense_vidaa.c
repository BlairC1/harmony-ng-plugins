/* Hisense VIDAA TVs over the TV's own MQTT broker: MQTT 3.1.1 over mutual TLS on port 36669.
 *
 * The TV wants the client certificate of the VIDAA mobile app (the user supplies it: it is not
 * ours to ship), a login derived from a client id and the time, and a 4-digit code it shows on
 * screen the first time. After the code it issues an access token (2 to 7 days) and a refresh
 * token (about 30 days); the plugin keeps them in HARMONY_PLUGIN_DATA and refreshes them.
 *
 * Remote keys are "sendkey" publishes; inputs, apps, volume and the power state are their own
 * topics. Power state comes from gettvinfo (fake_sleep_state), and PowerOn and PowerOff are
 * discrete although the TV's power key toggles. Wake-on-LAN for PowerOn while the TV is off the
 * network. One poll() loop, no threads.
 *
 * Protocol as in pyvidaa (MIT, Warren Rees) and the ha_vidaatv findings on VIDAA U7 firmware. */
#include "plugin.h"
#include "tls.h"
#include "wol.h"
#include <dirent.h>
#include <sys/stat.h>
#include <stdarg.h>

#define ID "hisense-vidaa"
#ifndef VIDAA_PORT
#define VIDAA_PORT 36669
#endif
#define CONNECT_MS 2500
#define REPLY_MS 3000
/* A state poll of a TV that is off must not hold up a key for long */
#define POLL_CONNECT_MS 600
/* Device state for the Hub (stateSource "plugin"). A connected TV announces standby and drops the
 * connection when it goes, so it is asked at once then (poll_soon) and otherwise only now and then.
 * One that is off is looked for with a TCP connect, and one that refuses the login is tried again. */
#ifndef STATE_MS
#define STATE_MS 60000
#endif
#ifndef STATE_GAP_MS
#define STATE_GAP_MS 10000 /* between two looks that an event asked for */
#endif
#ifndef STATE_OFF_MS
#define STATE_OFF_MS 25000
#endif
#ifndef STATE_LOST_MS
#define STATE_LOST_MS 60000
#endif
#define PAIR_MS 180000 /* a pairing left alone ends the polls for this long */
#define KEEPALIVE_S 20
#ifndef PING_IDLE_MS
#define PING_IDLE_MS 15000
#endif
#define PING_WAIT_MS 6000
#ifndef REFRESH_CHECK_MS
#define REFRESH_CHECK_MS (60 * 60 * 1000)
#endif
#define APPS_TTL_MS (10 * 60 * 1000)
/* The Hub's API, for Refresh Apps (loopback callers are admin without a token) */
#ifndef HUB_API_HOST
#define HUB_API_HOST "127.0.0.1"
#endif
#ifndef HUB_API_PORT
#define HUB_API_PORT 8089
#endif
/* A token this close to its end is refreshed (some TVs give access tokens of 2 days only, so a
 * larger margin would renew them on every connection) */
#define REFRESH_MARGIN_S (12 * 3600)

/* The login the VIDAA app derives (libmqttcrypt.so, as published by pyvidaa) */
#define BRAND "his"
#define PATTERN "38D65DC30F45109A369A86FCE866A85B"
#define SUFFIX_MODERN "h!i@s#$v%i^d&a*a" /* transport protocol >= 3290 */
#define SUFFIX_LEGACY "h*i&s%e!r^v0i1c9" /* older */
#define TIME_XOR 0x569814772b03a968ULL

enum { M_MODERN, M_MIDDLE, M_LEGACY, M_COUNT };
static const char *const s_method_names[M_COUNT] = { "modern", "middle", "legacy" };

static const char *s_data;

/* The plugin's recent log lines, for the Diag command (the Hub's API does not serve plugin logs) */
static char s_log[40][160];
static int s_log_n;

static void vlog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static int s_quiet; /* a state poll runs: only what changed is logged, the log is in RAM */
static void vlog(const char *fmt, ...) {
    if (s_quiet) return;
    char line[160];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    char when[16] = "";
    time_t now = time(NULL);
    struct tm tm;
    if (localtime_r(&now, &tm)) strftime(when, sizeof(when), "%H:%M:%S ", &tm);
    fputs(when, stdout);
    fputs(line, stdout);
    size_t n = strlen(line);
    while (n && line[n - 1] == '\n') line[--n] = '\0';
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    snprintf(s_log[s_log_n++ % 40], sizeof(s_log[0]), "%ld %.150s", (long)ts.tv_sec % 100000, line);
}


/* ---------------------------------------------------------------- client certificate ---- */

/* The VIDAA app's client certificate and key, from the device's config (PEM, line breaks may
 * be lost when pasted into a one-line field) or from client.crt / client.key in the data
 * folder. Kept in the data folder; read again when they change. */
static struct {
    int loaded, key_type;
    unsigned char cert[4096];
    br_x509_certificate chain;
    br_skey_decoder_context skey;
} s_cc;

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

/* The DER of the first PEM block whose label contains want, and its label. Characters outside
 * the base64 alphabet in the body are skipped, so a block that lost its line breaks (or got
 * spaces instead) still decodes. Length, -1 when there is none. */
static int pem_der(const char *text, const char *want, unsigned char *out, size_t out_sz, char *label, size_t label_sz) {
    const char *p = text;
    while ((p = strstr(p, "-----BEGIN ")) != NULL) {
        p += 11;
        const char *le = strstr(p, "-----");
        if (!le) return -1;
        snprintf(label, label_sz, "%.*s", (int)(le - p), p);
        const char *body = le + 5;
        const char *end = strstr(body, "-----END ");
        if (!end) return -1;
        if (!strstr(label, want) || strstr(label, "ENCRYPTED")) {
            p = end + 9;
            continue;
        }
        size_t n = 0;
        uint32_t acc = 0;
        int bits = 0;
        for (const char *q = body; q < end; q++) {
            int v = b64_val(*q);
            if (v < 0) continue;
            acc = acc << 6 | (uint32_t)v;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (n >= out_sz) return -1;
                out[n++] = (unsigned char)(acc >> bits);
            }
        }
        return n ? (int)n : -1;
    }
    return -1;
}

/* label and DER as PEM text, 64 characters a line */
static void pem_text(const char *label, const unsigned char *der, size_t len, char *out, size_t out_sz) {
    static char b64[8192];
    plg_base64(der, len, b64, sizeof(b64));
    size_t o = (size_t)snprintf(out, out_sz, "-----BEGIN %s-----\n", label);
    for (size_t i = 0; b64[i] && o + 70 < out_sz; i += 64) {
        o += (size_t)snprintf(out + o, out_sz - o, "%.64s\n", b64 + i);
        if (strlen(b64 + i) <= 64) break;
    }
    if (o < out_sz) snprintf(out + o, out_sz - o, "-----END %s-----\n", label);
}

static void cert_paths(char *crt, char *key, size_t sz) {
    snprintf(crt, sz, "%s/client.crt", s_data);
    snprintf(key, sz, "%s/client.key", s_data);
}

/* A whole file (up to sz - 1 bytes) as text; -1 when missing */
static int read_text(const char *path, char *buf, size_t sz) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    size_t n = fread(buf, 1, sz - 1, f);
    fclose(f);
    buf[n] = '\0';
    return (int)n;
}

/* text into path unless it already holds exactly that (/data is flash) */
static int write_if_changed(const char *path, const char *text, mode_t mode) {
    static char old[8192];
    if (read_text(path, old, sizeof(old)) >= 0 && strcmp(old, text) == 0) return 0;
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) return -1;
    size_t len = strlen(text);
    int ok = write(fd, text, len) == (ssize_t)len;
    close(fd);
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 1;
}

/* The certificate and key of a datagram's config ("client_cert", "client_key"), kept when they
 * decode and differ from the ones kept */
static void certs_from_config(const char *buf) {
    static char cert_in[6144], key_in[6144], pem[8192];
    static unsigned char der[4096];
    char label[64], crt_path[200], key_path[200];
    plg_json_str(buf, "client_cert", cert_in, sizeof(cert_in));
    plg_json_str(buf, "client_key", key_in, sizeof(key_in));
    if (!cert_in[0] || !key_in[0]) return;
    cert_paths(crt_path, key_path, sizeof(crt_path));
    int changed = 0;
    int n = pem_der(cert_in, "CERTIFICATE", der, sizeof(der), label, sizeof(label));
    if (n > 0) {
        pem_text("CERTIFICATE", der, (size_t)n, pem, sizeof(pem));
        changed |= write_if_changed(crt_path, pem, 0600) > 0;
    } else {
        vlog("[-] " ID ": the Client Certificate field holds no PEM certificate\n");
    }
    n = pem_der(key_in, "PRIVATE KEY", der, sizeof(der), label, sizeof(label));
    if (n > 0) {
        pem_text(label, der, (size_t)n, pem, sizeof(pem));
        changed |= write_if_changed(key_path, pem, 0600) > 0;
    } else {
        vlog("[-] " ID ": the Client Key field holds no unencrypted PEM private key\n");
    }
    memset(der, 0, sizeof(der));
    memset(key_in, 0, sizeof(key_in));
    memset(pem, 0, sizeof(pem));
    if (changed) {
        vlog("[*] " ID ": client certificate saved\n");
        s_cc.loaded = 0;
    }
}

#ifndef VIDAA_DEVICES_JSON
#define VIDAA_DEVICES_JSON "/data/harmony/config/devices.json"
#endif

/* The value of "key" in a device's JSON text (any white space around the colon) as a JSON
 * string with its quotes, or NULL */
static const char *json_val(const char *obj, const char *key, size_t *len) {
    char k[40];
    snprintf(k, sizeof(k), "\"%s\"", key);
    for (const char *q = strstr(obj, k); q; q = strstr(q + 1, k)) {
        const char *v = q + strlen(k);
        while (*v == ' ' || *v == '\t' || *v == '\n' || *v == '\r') v++;
        if (*v != ':') continue;
        v++;
        while (*v == ' ' || *v == '\t' || *v == '\n' || *v == '\r') v++;
        if (*v != '"') continue;
        const char *e = v + 1;
        while (*e && *e != '"') e += *e == '\\' && e[1] ? 2 : 1;
        if (!*e) return NULL;
        *len = (size_t)(e - v + 1);
        return v;
    }
    return NULL;
}

/* A device of this plugin: its certificate and key kept. 1 when it was one with both. */
static int device_certs(const char *obj) {
    size_t pl, cl, kl;
    const char *plugin = json_val(obj, "plugin", &pl);
    if (!plugin || pl != strlen(ID) + 2 || strncmp(plugin + 1, ID, strlen(ID)) != 0) return 0;
    const char *cert = json_val(obj, "client_cert", &cl), *key = json_val(obj, "client_key", &kl);
    if (!cert || !key || cl < 3 || kl < 3) return 0;
    static char buf[16384];
    snprintf(buf, sizeof(buf), "{\"client_cert\":%.*s,\"client_key\":%.*s}", (int)cl, cert, (int)kl, key);
    certs_from_config(buf);
    memset(buf, 0, sizeof(buf));
    return 1;
}

/* fn for the JSON text of each device in the Hub's devices.json, until it returns 1 */
static void each_device(int (*fn)(const char *obj)) {
    FILE *f = fopen(VIDAA_DEVICES_JSON, "r");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0 || sz > 1024 * 1024) {
        fclose(f);
        return;
    }
    char *text = malloc((size_t)sz + 1);
    if (!text) {
        fclose(f);
        return;
    }
    size_t n = fread(text, 1, (size_t)sz, f);
    fclose(f);
    text[n] = '\0';
    /* each device object of {"devices": [ {...}, ... ]}, found by depth outside strings */
    int depth = 0, in_str = 0;
    char *dev = NULL;
    for (char *c = text; *c; c++) {
        if (in_str) {
            if (*c == '\\' && c[1]) c++;
            else if (*c == '"') in_str = 0;
            continue;
        }
        if (*c == '"') in_str = 1;
        else if (*c == '{' || *c == '[') {
            if (*c == '{' && depth == 2) dev = c;
            depth++;
        } else if (*c == '}' || *c == ']') {
            depth--;
            if (*c == '}' && depth == 2 && dev) {
                char keep = c[1];
                c[1] = '\0';
                int done = fn(dev);
                c[1] = keep;
                dev = NULL;
                if (done) break;
            }
        }
    }
    memset(text, 0, n);
    free(text);
}

/* The certificate and key of the first device of this plugin in devices.json. Saving a device
 * sends the plugin nothing, and a pairing request carries only the address: without this the
 * first pairing would need a command sent to the device before it. */
static void certs_from_devices(void) { each_device(device_certs); }

/* 0 when a client certificate and key are ready for the TLS handshake */
static int certs_load(void) {
    if (s_cc.loaded) return s_cc.key_type ? 0 : -1;
    s_cc.loaded = 1;
    s_cc.key_type = 0;
    static char text[8192];
    static unsigned char kder[4096];
    char label[64], crt_path[200], key_path[200];
    cert_paths(crt_path, key_path, sizeof(crt_path));
    if (read_text(crt_path, text, sizeof(text)) < 0) return -1;
    int n = pem_der(text, "CERTIFICATE", s_cc.cert, sizeof(s_cc.cert), label, sizeof(label));
    if (read_text(key_path, text, sizeof(text)) < 0 || n <= 0) return -1;
    int k = pem_der(text, "PRIVATE KEY", kder, sizeof(kder), label, sizeof(label));
    memset(text, 0, sizeof(text));
    if (k <= 0) return -1;
    br_skey_decoder_init(&s_cc.skey);
    br_skey_decoder_push(&s_cc.skey, kder, (size_t)k);
    memset(kder, 0, sizeof(kder));
    if (br_skey_decoder_last_error(&s_cc.skey) != 0) {
        vlog("[-] " ID ": the client key does not decode (BearSSL error %d)\n", br_skey_decoder_last_error(&s_cc.skey));
        return -1;
    }
    s_cc.chain.data = s_cc.cert;
    s_cc.chain.data_len = (size_t)n;
    s_cc.key_type = br_skey_decoder_key_type(&s_cc.skey);
    return 0;
}

/* -------------------------------------------------------------------------- TLS ---- */

static int s_tls_err; /* BearSSL error of the last failed handshake */

/* tls_open of tls.h, with the client certificate when there is one */
static int vt_tls_open(tls_conn_t *t, int fd, const char *pin_path) {
    memset(&t->x, 0, sizeof(t->x));
    t->x.vtable = &tls_x_vtable;
    if (pin_path) plg_read_file(pin_path, t->x.expect, sizeof(t->x.expect));
    t->fd = fd;
    tls_client_init(&t->sc);
    br_ssl_engine_set_x509(&t->sc.eng, &t->x.vtable);
    if (certs_load() == 0) {
        if (s_cc.key_type == BR_KEYTYPE_RSA) {
            br_ssl_client_set_single_rsa(&t->sc, &s_cc.chain, 1, br_skey_decoder_get_rsa(&s_cc.skey),
                                         br_rsa_pkcs1_sign_get_default());
        } else {
            br_ssl_client_set_single_ec(&t->sc, &s_cc.chain, 1, br_skey_decoder_get_ec(&s_cc.skey), BR_KEYTYPE_SIGN,
                                        BR_KEYTYPE_RSA, br_ec_get_default(), br_ecdsa_sign_asn1_get_default());
        }
    }
    br_ssl_engine_set_buffer(&t->sc.eng, t->iobuf, sizeof(t->iobuf), 1);
    br_ssl_client_reset(&t->sc, NULL, 0);
    br_sslio_init(&t->ioc, &t->sc.eng, tls_sock_read, &t->fd, tls_sock_write, &t->fd);
    if (br_sslio_flush(&t->ioc) != 0) {
        int err = br_ssl_engine_last_error(&t->sc.eng);
        s_tls_err = err;
        if (err == BR_ERR_X509_NOT_TRUSTED) {
            vlog("[-] " ID ": the TV shows another key than the one pinned in %s: refused (pair again to trust "
                   "the new key)\n", pin_path ? pin_path : "");
        } else if (s_cc.key_type == 0) {
            vlog("[-] " ID ": TLS handshake failed (BearSSL error %d): the TV probably wants the VIDAA client "
                   "certificate (Client Certificate and Client Key in the device settings)\n", err);
        } else {
            vlog("[-] " ID ": TLS handshake failed (BearSSL error %d)\n", err);
        }
        close(fd);
        t->fd = -1;
        return -1;
    }
    if (pin_path && !t->x.expect[0] && plg_write_file(pin_path, t->x.got, 0644) == 0) {
        vlog("[*] " ID ": pinned the TV's key in %s\n", pin_path);
    }
    return 0;
}

/* ------------------------------------------------------------------------- MQTT ---- */

static tls_conn_t s_tls = { .fd = -1 };
static struct {
    int up;                /* MQTT session open */
    char host[64];
    char client[160];      /* the client id (also in the topics) */
    char user[64];
    int method;
    uint64_t last_tx, last_rx, ping_ms;
} s_tv;

/* What the TV said since it was last cleared */
static struct {
    int connack;           /* -1 none yet, else its return code */
    int tvinfo;            /* -1 none, 0 standby, 1 on */
    int pin_shown, connect_ack, auth, token, apps, sources;
    int sleep_seen;
} s_ev;

static unsigned char s_pkt[49152];
static char s_topic[256];
static char *s_payload = "";
static char s_apps[32768];
static char s_sources[8192];
static uint64_t s_apps_ms;
static uint16_t s_pid;

static void tv_close(void) {
    if (s_tls.fd >= 0) {
        if (s_tv.up) {
            static const unsigned char disc[2] = { 0xE0, 0 };
            tls_write(&s_tls, disc, sizeof(disc));
        }
        tls_close(&s_tls);
    }
    s_tv.up = 0;
    s_tv.ping_ms = 0;
    s_apps_ms = 0;
}

static int mq_send(unsigned char type, const unsigned char *body, size_t len) {
    unsigned char hdr[5];
    size_t h = 0;
    hdr[h++] = type;
    size_t l = len;
    do {
        unsigned char b = l % 128;
        l /= 128;
        hdr[h++] = l ? (unsigned char)(b | 128) : b;
    } while (l && h < sizeof(hdr));
    if (tls_write(&s_tls, hdr, h) != 0 || (len && tls_write(&s_tls, body, len) != 0)) {
        vlog("[-] " ID ": write to %s failed\n", s_tv.host);
        tv_close();
        return -1;
    }
    s_tv.last_tx = plg_mono_ms();
    return 0;
}

static size_t put_str(unsigned char *p, const char *s) {
    size_t n = strlen(s);
    p[0] = (unsigned char)(n >> 8);
    p[1] = (unsigned char)n;
    memcpy(p + 2, s, n);
    return n + 2;
}

/* A QoS 0 publish */
static int mq_publish(const char *topic, const char *payload) {
    static unsigned char body[4096];
    size_t tl = strlen(topic), pl = strlen(payload);
    if (tl + pl + 2 > sizeof(body)) return -1;
    size_t o = put_str(body, topic);
    memcpy(body + o, payload, pl);
    return mq_send(0x30, body, o + pl);
}

/* One packet from the TV. Its type (the high nibble), with a PUBLISH's topic and payload in
 * s_topic and s_payload (cut when longer than s_pkt). -1 when the connection failed. */
static int mq_read(void) {
    unsigned char b;
    if (tls_read(&s_tls, &b, 1) != 0) return -1;
    int type = b >> 4, flags = b & 15;
    size_t len = 0, mul = 1;
    for (int i = 0; i < 4; i++) {
        unsigned char c;
        if (tls_read(&s_tls, &c, 1) != 0) return -1;
        len += (size_t)(c & 127) * mul;
        mul *= 128;
        if (!(c & 128)) break;
    }
    size_t keep = len < sizeof(s_pkt) - 1 ? len : sizeof(s_pkt) - 1;
    if (keep && tls_read(&s_tls, s_pkt, keep) != 0) return -1;
    for (size_t left = len - keep; left;) { /* the part that does not fit: read and dropped */
        unsigned char sink[512];
        size_t n = left < sizeof(sink) ? left : sizeof(sink);
        if (tls_read(&s_tls, sink, n) != 0) return -1;
        left -= n;
    }
    s_pkt[keep] = '\0';
    s_tv.last_rx = plg_mono_ms();
    s_tv.ping_ms = 0;
    s_topic[0] = '\0';
    s_payload = "";
    if (type == 3 && keep >= 2) {
        size_t tl = (size_t)s_pkt[0] << 8 | s_pkt[1];
        if (tl + 2 > keep) return type;
        snprintf(s_topic, sizeof(s_topic), "%.*s", (int)tl, (const char *)s_pkt + 2);
        size_t o = tl + 2;
        int qos = (flags >> 1) & 3;
        if (qos && o + 2 <= keep) {
            unsigned char ack[2] = { s_pkt[o], s_pkt[o + 1] };
            o += 2;
            mq_send(qos == 1 ? 0x40 : 0x50, ack, 2);
        }
        s_payload = (char *)s_pkt + o;
    } else if (type == 2 && keep >= 2) {
        s_ev.connack = s_pkt[1];
    }
    return type;
}

static int ends_with(const char *s, const char *tail) {
    size_t a = strlen(s), b = strlen(tail);
    return a >= b && strcmp(s + a - b, tail) == 0;
}

static void session_save_token(const char *payload);
static void json_get(const char *buf, const char *key, char *out, size_t out_sz);

/* The last topics the TV sent, for the pairing messages (topics only: payloads hold tokens) */
static char s_seen[8][260];
static int s_seen_n;

static void seen_list(char *out, size_t sz) {
    size_t o = 0;
    out[0] = '\0';
    int n = s_seen_n < 8 ? s_seen_n : 8;
    for (int i = 0; i < n && o + 2 < sz; i++) {
        const char *t = s_seen[(s_seen_n - n + i) % 8];
        /* /remoteapp/mobile/<client>/x/y as x/y, broadcasts as broadcast/x/y */
        if (strncmp(t, "/remoteapp/mobile/", 18) == 0) {
            t += 18;
            const char *slash = strchr(t, '/');
            if (slash && memchr(t, '$', (size_t)(slash - t))) t = slash + 1;
        }
        o += (size_t)snprintf(out + o, sz - o, "%s%.60s", i ? ", " : "", t);
        if (o >= sz) break;
    }
}

/* The TVs whose state this plugin reports, from devices.json, and whether each takes the Hub's
 * login. `lost` stays until a login works again: a TV that is off cannot say. */
#define MAX_TVS 4
static struct tv_state { char id[48], host[64]; int lost, power; uint64_t last, next; } s_tvs[MAX_TVS];
static int s_ntvs;

/* Something happened at the TV: look at its state in after_ms, but not within gap_ms of the last look */
static void poll_soon(const char *host, int after_ms, int gap_ms) {
    for (int i = 0; i < s_ntvs; i++) {
        struct tv_state *t = &s_tvs[i];
        if (strcmp(t->host, host) != 0 || t->lost) continue;
        uint64_t at = plg_mono_ms() + (uint64_t)after_ms;
        if (t->last && at < t->last + (uint64_t)gap_ms) at = t->last + (uint64_t)gap_ms;
        if (at < t->next) t->next = at;
    }
}

static void on_publish(void) {
    const char *t = s_topic, *p = s_payload;
    snprintf(s_seen[s_seen_n++ % 8], sizeof(s_seen[0]), "%s", t);
    vlog("[*] " ID ": <- %s\n", t);
    if (ends_with(t, "/platform_service/data/gettvinfo")) {
        char v[16];
        json_get(p, "fake_sleep_state", v, sizeof(v));
        vlog("[*] " ID ": gettvinfo fake_sleep_state=%s\n", v[0] ? v : "(none)");
        if (v[0]) s_ev.tvinfo = strcmp(v, "0") != 0;
    } else if (ends_with(t, "/ui_service/data/authentication")) {
        s_ev.pin_shown = 1;
    } else if (ends_with(t, "/ui_service/data/authenticationcode")) {
        char rv[16];
        json_get(p, "result", rv, sizeof(rv));
        long r = rv[0] ? strtol(rv, NULL, 10) : -1;
        s_ev.auth = r == 1 ? 1 : -1;
    } else if (ends_with(t, "/ui_service/data/vidaa_app_connect")) {
        s_ev.connect_ack = 1;
    } else if (ends_with(t, "/platform_service/data/tokenissuance")) {
        session_save_token(p);
    } else if (ends_with(t, "/ui_service/data/applist")) {
        snprintf(s_apps, sizeof(s_apps), "%s", p);
        s_apps_ms = plg_mono_ms();
        s_ev.apps = 1;
    } else if (ends_with(t, "/ui_service/data/sourcelist")) {
        snprintf(s_sources, sizeof(s_sources), "%s", p);
        s_ev.sources = 1;
    } else if (ends_with(t, "/platform_service/actions/tvsleep")) {
        vlog("[*] " ID ": %s announced standby\n", s_tv.host);
        s_ev.sleep_seen = 1;
        poll_soon(s_tv.host, 1000, 0);
    } else if (ends_with(t, "/broadcast/ui_service/state")) {
        for (int i = 0; i < s_ntvs; i++) { /* something is on the screen of a TV that was off */
            if (s_tvs[i].power != 1 && strcmp(s_tvs[i].host, s_tv.host) == 0) poll_soon(s_tv.host, 1000, STATE_GAP_MS);
        }
    }
}

/* Reads what the TV sent, for up to wait_ms (0: only what is there now), until *flag is set
 * (flag NULL: for the whole time). The value of *flag at the end, 0 without flag. */
static int pump(int wait_ms, const volatile int *flag) {
    uint64_t end = plg_mono_ms() + (uint64_t)wait_ms;
    for (;;) {
        if (flag && *flag) return *flag;
        if (s_tls.fd < 0) return flag ? *flag : 0;
        int left = (int)(end - plg_mono_ms());
        if (left < 0) left = 0;
        if (!tls_pending(&s_tls)) {
            struct pollfd pfd = { .fd = s_tls.fd, .events = POLLIN };
            int pr = poll(&pfd, 1, left);
            if (pr < 0 && errno == EINTR) continue;
            if (pr <= 0) return flag ? *flag : 0;
        }
        int type = mq_read();
        if (type < 0) {
            if (s_tv.up) vlog("[*] " ID ": %s closed the connection\n", s_tv.host);
            if (s_tv.up) poll_soon(s_tv.host, 1000, STATE_GAP_MS);
            tv_close();
            return flag ? *flag : 0;
        }
        if (type == 3 && s_topic[0]) on_publish();
    }
}

/* /remoteapp/tv/<service>/<client>/actions/<action>; an action written "data/<name>" (gettoken)
 * goes to /remoteapp/tv/<service>/<client>/data/<name> */
static void topic(char *out, size_t sz, const char *service, const char *action) {
    int data = strncmp(action, "data/", 5) == 0;
    snprintf(out, sz, "/remoteapp/tv/%s/%s/%s%s", service, s_tv.client, data ? "" : "actions/", action);
}

static int tv_publish(const char *service, const char *action, const char *payload) {
    char t[320];
    topic(t, sizeof(t), service, action);
    return s_tv.up ? mq_publish(t, payload) : -1;
}

static int mq_subscribe(void) {
    static const char *const mine[] = {
        "ui_service/data/authentication", "ui_service/data/authenticationcode", "ui_service/data/vidaa_app_connect",
        "platform_service/data/tokenissuance", "platform_service/data/gettvinfo", "ui_service/data/applist",
        "ui_service/data/sourcelist", "ui_service/data/state",
    };
    static const char *const broadcast[] = {
        "/remoteapp/mobile/broadcast/ui_service/state", "/remoteapp/mobile/broadcast/platform_service/actions/tvsleep",
    };
    static unsigned char body[2048];
    size_t o = 0;
    s_pid = (uint16_t)(s_pid + 1 ? s_pid + 1 : 1);
    body[o++] = (unsigned char)(s_pid >> 8);
    body[o++] = (unsigned char)s_pid;
    char t[320];
    for (size_t i = 0; i < sizeof(mine) / sizeof(mine[0]); i++) {
        snprintf(t, sizeof(t), "/remoteapp/mobile/%s/%s", s_tv.client, mine[i]);
        o += put_str(body + o, t);
        body[o++] = 0;
    }
    for (size_t i = 0; i < sizeof(broadcast) / sizeof(broadcast[0]); i++) {
        o += put_str(body + o, broadcast[i]);
        body[o++] = 0;
    }
    return mq_send(0x82, body, o);
}

/* TLS and an MQTT session to host with this login. 0 when the TV took it, the CONNACK code
 * when it refused it, -1 when the TV did not answer, -2 when TLS failed. */
static int open_session(const char *host, const char *client, const char *user, const char *pass) {
    tv_close();
    int fd = plg_tcp_connect(host, VIDAA_PORT, s_quiet ? POLL_CONNECT_MS : CONNECT_MS);
    if (fd < 0) return -1;
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    char pin[200];
    snprintf(pin, sizeof(pin), "%s/tv-%s.pin", s_data, host);
    if (vt_tls_open(&s_tls, fd, pin) != 0) return -2;
    snprintf(s_tv.host, sizeof(s_tv.host), "%s", host);
    snprintf(s_tv.client, sizeof(s_tv.client), "%s", client);
    snprintf(s_tv.user, sizeof(s_tv.user), "%s", user);
    static unsigned char body[4608];
    size_t o = put_str(body, "MQTT");
    body[o++] = 4;    /* 3.1.1 */
    body[o++] = 0xC2; /* user name, password, clean session */
    body[o++] = 0;
    body[o++] = KEEPALIVE_S;
    if (strlen(client) + strlen(user) + strlen(pass) + 6 > sizeof(body) - o) {
        tv_close();
        return -1;
    }
    o += put_str(body + o, client);
    o += put_str(body + o, user);
    o += put_str(body + o, pass);
    s_ev.connack = -1;
    if (mq_send(0x10, body, o) != 0) return -1;
    uint64_t end = plg_mono_ms() + REPLY_MS;
    while (s_ev.connack < 0 && s_tls.fd >= 0 && plg_mono_ms() < end) {
        struct pollfd pfd = { .fd = s_tls.fd, .events = POLLIN };
        if (!tls_pending(&s_tls) && poll(&pfd, 1, (int)(end - plg_mono_ms())) <= 0) continue;
        if (mq_read() < 0) break;
    }
    int rc = s_ev.connack;
    if (rc != 0) {
        tv_close();
        return rc < 0 ? -1 : rc;
    }
    s_tv.up = 1;
    if (mq_subscribe() != 0) return -1;
    return 0;
}

/* -------------------------------------------------------------------- login, tokens ---- */

static void md5_hex(const char *s, char out[33]) {
    br_md5_context c;
    unsigned char h[16];
    br_md5_init(&c);
    br_md5_update(&c, s, strlen(s));
    br_md5_out(&c, h);
    for (int i = 0; i < 16; i++) snprintf(out + 2 * i, 3, "%02X", h[i]);
}

/* The VIDAA app's login for uuid (a MAC-like id) at time ts */
static void make_login(const char *uuid, int method, time_t ts, char *client, size_t csz, char *user, size_t usz,
                       char *pass, size_t psz) {
    char in[160], h[33], vh[33];
    snprintf(in, sizeof(in), PATTERN "$%s", uuid);
    md5_hex(in, h);
    snprintf(client, csz, "%s$" BRAND "$%.6s_vidaacommon_001", uuid, h);
    unsigned long long t = (unsigned long long)ts;
    if (method == M_LEGACY) snprintf(user, usz, BRAND "$%llu", t);
    else snprintf(user, usz, BRAND "$%llu", t ^ TIME_XOR);
    unsigned sum = 0;
    for (unsigned long long x = t; x; x /= 10) sum += (unsigned)(x % 10);
    snprintf(in, sizeof(in), BRAND "%u%s", sum % 10, method == M_MODERN ? SUFFIX_MODERN : SUFFIX_LEGACY);
    md5_hex(in, vh);
    snprintf(in, sizeof(in), "%llu$%.6s", t, vh);
    md5_hex(in, h);
    snprintf(pass, psz, "%s", h);
}

/* The login and tokens the TV gave, per TV: session-<host> in the data folder */
typedef struct {
    char client[160], user[64], access[2048], refresh[2048];
    long long access_until, refresh_until;
    int method;
} session_t;

static void session_path(const char *host, char *out, size_t sz) {
    snprintf(out, sz, "%s/session-%s", s_data, host);
}

static int session_load(const char *host, session_t *s) {
    char path[200];
    static char text[8192];
    memset(s, 0, sizeof(*s));
    session_path(host, path, sizeof(path));
    if (read_text(path, text, sizeof(text)) < 0) return -1;
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq++ = '\0';
        if (!strcmp(line, "client")) snprintf(s->client, sizeof(s->client), "%s", eq);
        else if (!strcmp(line, "user")) snprintf(s->user, sizeof(s->user), "%s", eq);
        else if (!strcmp(line, "access")) snprintf(s->access, sizeof(s->access), "%s", eq);
        else if (!strcmp(line, "refresh")) snprintf(s->refresh, sizeof(s->refresh), "%s", eq);
        else if (!strcmp(line, "access_until")) s->access_until = atoll(eq);
        else if (!strcmp(line, "refresh_until")) s->refresh_until = atoll(eq);
        else if (!strcmp(line, "method")) s->method = atoi(eq);
    }
    memset(text, 0, sizeof(text));
    return s->client[0] && s->user[0] && s->access[0] ? 0 : -1;
}

static int session_save(const char *host, const session_t *s) {
    char path[200];
    static char text[8192];
    session_path(host, path, sizeof(path));
    snprintf(text, sizeof(text), "client=%s\nuser=%s\naccess=%s\nrefresh=%s\naccess_until=%lld\nrefresh_until=%lld\nmethod=%d\n",
             s->client, s->user, s->access, s->refresh, s->access_until, s->refresh_until, s->method);
    int rc = write_if_changed(path, text, 0600);
    memset(text, 0, sizeof(text));
    return rc < 0 ? -1 : 0;
}

/* Why the last tokenissuance was not kept (for the pairing message) */
static char s_token_err[400];

/* The value of key in a JSON object, a string (escapes undone) or a bare value, with any white
 * space around the colon. Empty when missing. */
static void json_get(const char *buf, const char *key, char *out, size_t out_sz) {
    size_t len;
    out[0] = '\0';
    const char *v = json_val(buf, key, &len);
    if (v) {
        static char tmp[4200];
        snprintf(tmp, sizeof(tmp), "{\"v\":%.*s}", (int)(len < 4100 ? len : 4100), v);
        plg_json_str(tmp, "v", out, out_sz);
        return;
    }
    char k[64];
    snprintf(k, sizeof(k), "\"%s\"", key);
    const char *q = strstr(buf, k);
    if (!q) return;
    q += strlen(k);
    while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
    if (*q++ != ':') return;
    while (*q == ' ' || *q == '\t' || *q == '\n' || *q == '\r') q++;
    size_t i = 0;
    while (*q && *q != ',' && *q != '}' && *q != ' ' && *q != '\n' && i + 1 < out_sz) out[i++] = *q++;
    out[i] = '\0';
}

/* The key names of a JSON object, for a message (values left out: they are secrets) */
static void json_keys(const char *buf, char *out, size_t sz) {
    size_t o = 0;
    out[0] = '\0';
    int depth = 0, in_str = 0;
    const char *str = NULL;
    for (const char *c = buf; *c && o + 2 < sz; c++) {
        if (in_str) {
            if (*c == '\\' && c[1]) c++;
            else if (*c == '"') {
                in_str = 0;
                const char *n = c + 1;
                while (*n == ' ' || *n == '\t' || *n == '\n' || *n == '\r') n++;
                if (*n == ':' && depth == 1) {
                    o += (size_t)snprintf(out + o, sz - o, "%s%.*s", o ? " " : "", (int)(c - str), str);
                }
            }
            continue;
        }
        if (*c == '"') {
            in_str = 1;
            str = c + 1;
        } else if (*c == '{' || *c == '[') depth++;
        else if (*c == '}' || *c == ']') depth--;
    }
    if (o >= sz) out[sz - 1] = '\0';
}

/* A tokenissuance: the tokens of the open session, kept */
static void session_save_token(const char *payload) {
    static session_t s;
    char v[32];
    memset(&s, 0, sizeof(s));
    json_get(payload, "accesstoken", s.access, sizeof(s.access));
    json_get(payload, "refreshtoken", s.refresh, sizeof(s.refresh));
    if (!s.access[0]) {
        char keys[160];
        json_keys(payload, keys, sizeof(keys));
        snprintf(s_token_err, sizeof(s_token_err), "no accesstoken in it (%zu bytes, keys: %s)", strlen(payload),
                 keys[0] ? keys : "none");
        vlog("[-] " ID ": tokenissuance without a token: %s\n", s_token_err);
        return;
    }
    long long now = (long long)time(NULL);
    json_get(payload, "accesstoken_duration_day", v, sizeof(v));
    s.access_until = now + (v[0] ? atoll(v) : 7) * 86400;
    json_get(payload, "refreshtoken_duration_day", v, sizeof(v));
    s.refresh_until = now + (v[0] ? atoll(v) : 30) * 86400;
    snprintf(s.client, sizeof(s.client), "%s", s_tv.client);
    snprintf(s.user, sizeof(s.user), "%s", s_tv.user);
    s.method = s_tv.method;
    if (session_save(s_tv.host, &s) == 0) {
        vlog("[+] " ID ": tokens of %s saved (access for %lld days)\n", s_tv.host, (s.access_until - now) / 86400);
        s_ev.token = 1;
        s_token_err[0] = '\0';
    } else {
        snprintf(s_token_err, sizeof(s_token_err), "not saved in %.120s (%s)", s_data, strerror(errno));
        vlog("[-] " ID ": tokens of %s %s\n", s_tv.host, s_token_err);
    }
    memset(&s, 0, sizeof(s));
}

/* Asks for new tokens with the refresh token (the session was opened with it) */
static int refresh_tokens(const session_t *ss) {
    static char payload[4400], esc[4300];
    plg_json_escape(ss->refresh, esc, sizeof(esc));
    snprintf(payload, sizeof(payload), "{\"refreshtoken\":\"%s\"}", esc);
    s_ev.token = 0;
    if (tv_publish("platform_service", "data/gettoken", payload) != 0) return -1;
    return pump(REPLY_MS, &s_ev.token) ? 0 : -1;
}

static int s_tv_rc;            /* the last tv_connect or send of the command being handled */
static uint64_t s_report_at;   /* the next report to the Hub, 0: now */

/* What a login to host ended with: 0 taken, -2 refused or never paired */
static void note_login(const char *host, int rc) {
    for (int i = 0; i < s_ntvs; i++) {
        struct tv_state *t = &s_tvs[i];
        if (strcmp(t->host, host) != 0 || t->lost == (rc == -2)) continue;
        t->lost = rc == -2;
        int q = s_quiet;
        s_quiet = 0;
        if (t->lost) vlog("[-] " ID ": PAIRING LOST: %s does not accept the Hub: press Pair with TV in the device settings\n", host);
        else vlog("[+] " ID ": %s accepts the Hub again\n", host);
        s_quiet = q;
        t->next = 0;
        s_report_at = 0;
    }
}

static int tv_login(const char *host);

/* A session to host that takes commands. 0 when ready; -1 when the TV is off the network, -2 when
 * it refuses the Hub's login or was never paired (it may well be on). */
static int tv_connect(const char *host) {
    if (s_tv.up && strcmp(s_tv.host, host) == 0) return s_tv_rc = 0;
    int rc = tv_login(host);
    if (rc != -1) note_login(host, rc);
    return s_tv_rc = rc;
}

static int tv_login(const char *host) {
    session_t ss;
    if (session_load(host, &ss) != 0) {
        vlog("[-] " ID ": %s is not paired yet: press Pair with TV in the device settings\n", host);
        return -2;
    }
    long long now = (long long)time(NULL);
    int access_ok = !ss.access_until || now < ss.access_until - 3600;
    int refresh_ok = ss.refresh[0] && (!ss.refresh_until || now < ss.refresh_until);
    s_tv.method = ss.method;
    /* The access token while it lasts; else the refresh token, then new tokens */
    int rc = open_session(host, ss.client, ss.user, access_ok || !refresh_ok ? ss.access : ss.refresh);
    int with_refresh = !(access_ok || !refresh_ok);
    if ((rc == 4 || rc == 5) && !with_refresh && ss.refresh[0]) {
        rc = open_session(host, ss.client, ss.user, ss.refresh);
        with_refresh = 1;
    }
    if (rc != 0) {
        if (rc > 0 && rc != 3) {
            vlog("[-] " ID ": %s refused the Hub's tokens (code %d): pair again\n", host, rc);
        } else if (rc == -1) {
            vlog("[-] " ID ": %s does not answer (off, or network standby is off)\n", host);
        }
        memset(&ss, 0, sizeof(ss));
        /* 3 is "server unavailable"; another key than the pinned one is a TV that was reset */
        return (rc > 0 && rc != 3) || (rc == -2 && s_tls_err == BR_ERR_X509_NOT_TRUSTED) ? -2 : -1;
    }
    vlog("[+] " ID ": connected to %s\n", host);
    if (with_refresh || (ss.access_until && now > ss.access_until - REFRESH_MARGIN_S)) {
        if (refresh_tokens(&ss) != 0) vlog("[-] " ID ": %s did not give new tokens\n", host);
    }
    memset(&ss, 0, sizeof(ss));
    wol_learn(s_data, host);
    return 0;
}

/* -------------------------------------------------------------------------- pairing ---- */

static struct { char host[64]; uint64_t at; } s_pair;

static void pair_status(int ok, const char *action, const char *stage, const char *msg) {
    plg_status(ID, ok, action, stage, msg, "");
    vlog("[%c] " ID ": %s\n", ok ? '+' : '-', msg);
}

/* A new client id: a random locally administered MAC, as the VIDAA app uses its own */
static void new_uuid(char out[18]) {
    unsigned char m[6];
    if (plg_random(m, sizeof(m)) != 0) {
        uint64_t t = plg_mono_ms() ^ (uint64_t)getpid() << 20 ^ (uint64_t)time(NULL);
        memcpy(m, &t, sizeof(m));
    }
    m[0] = (unsigned char)((m[0] & 0xFC) | 0x02);
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static void start_pair(const char *host) {
    struct in_addr a;
    s_pair.host[0] = '\0';
    if (plg_resolve_ipv4(host, &a) != 0) {
        pair_status(0, "start", "error", "Enter the TV's address (IPv4 or a host name the Hub can resolve)");
        return;
    }
    if (time(NULL) < 1700000000) {
        pair_status(0, "start", "error", "The Hub's clock is not set (the TV checks the time of the login): wait for NTP");
        return;
    }
    tv_close();
    certs_from_devices(); /* the certificate of a device saved since the last command */
    char pin[200];
    snprintf(pin, sizeof(pin), "%s/tv-%s.pin", s_data, host);
    unlink(pin); /* a new pairing trusts the key the TV shows now */
    char uuid[18], client[160], user[64], pass[40];
    new_uuid(uuid);
    int rc = -1;
    for (int m = M_MODERN; m < M_COUNT; m++) {
        make_login(uuid, m, time(NULL), client, sizeof(client), user, sizeof(user), pass, sizeof(pass));
        s_tv.method = m;
        rc = open_session(host, client, user, pass);
        if (rc == 0) {
            vlog("[*] " ID ": %s took the %s login\n", host, s_method_names[m]);
            break;
        }
        if (rc != 4 && rc != 5) break; /* not a refused login: another method changes nothing */
    }
    if (rc != 0) {
        char msg[200];
        if (rc == -2 && !s_cc.key_type) {
            snprintf(msg, sizeof(msg), "TLS with the TV failed: save the device with the VIDAA Client Certificate and "
                                       "Client Key first, then pair");
        } else if (rc == -2) {
            snprintf(msg, sizeof(msg), "TLS with the TV failed (BearSSL error %d) although the client certificate "
                                       "was sent", s_tls_err);
        } else if (rc > 0) {
            snprintf(msg, sizeof(msg), "The TV refused the login (code %d): check that the TV's date and time are right", rc);
        } else {
            snprintf(msg, sizeof(msg), "The TV does not answer: turn it on and check the address");
        }
        pair_status(0, "start", "error", msg);
        return;
    }
    s_ev.pin_shown = s_ev.connect_ack = 0;
    tv_publish("ui_service", "vidaa_app_connect", "{\"app_version\":2,\"connect_result\":0,\"device_type\":\"Mobile App\"}");
    pump(4000, &s_ev.pin_shown);
    snprintf(s_pair.host, sizeof(s_pair.host), "%s", host);
    s_pair.at = plg_mono_ms();
    pair_status(1, "start", "need_pin", s_ev.pin_shown || !s_ev.connect_ack ? "Enter the 4-digit code shown on the TV"
                                       : "The TV took the request: enter the 4-digit code if it shows one");
}

static void finish_pair(const char *pin) {
    if (!s_pair.host[0] || !s_tv.up || strcmp(s_tv.host, s_pair.host) != 0) {
        pair_status(0, "pin", "error", "No pairing in progress: press Pair with TV again");
        return;
    }
    char digits[8] = "";
    size_t n = 0;
    for (const char *p = pin; *p && n < sizeof(digits) - 1; p++) if (*p >= '0' && *p <= '9') digits[n++] = *p;
    digits[n] = '\0';
    if (n < 4) {
        pair_status(0, "pin", "error", "Enter the 4-digit code shown on the TV");
        return;
    }
    char payload[48];
    snprintf(payload, sizeof(payload), "{\"authNum\":%ld}", strtol(digits, NULL, 10)); /* a number, not a string */
    s_ev.auth = 0;
    if (tv_publish("ui_service", "authenticationcode", payload) != 0 || pump(6000, &s_ev.auth) != 1) {
        pair_status(0, "pin", "error", s_ev.auth < 0 ? "The TV did not accept the code: press Pair with TV again"
                                                       : "The TV did not answer the code: press Pair with TV again");
        s_pair.host[0] = '\0';
        tv_close();
        return;
    }
    s_ev.token = 0;
    s_seen_n = 0;
    s_token_err[0] = '\0';
    tv_publish("platform_service", "data/gettoken", "{\"refreshtoken\":\"\"}");
    tv_publish("ui_service", "authenticationcodeclose", "");
    pump(8000, &s_ev.token); /* the Hub waits 15 s for the whole step */
    s_pair.host[0] = '\0';
    if (!s_ev.token) {
        /* the session stays open: a token that comes later is still kept */
        char seen[300], msg[512];
        seen_list(seen, sizeof(seen));
        if (s_token_err[0]) {
            snprintf(msg, sizeof(msg), "The TV sent its token but the plugin could not keep it: %.400s", s_token_err);
        } else {
            snprintf(msg, sizeof(msg), "The TV took the code but sent no token within 8 s (it sent: %s). If a command "
                                       "works now, the token came late; else press Pair with TV again",
                     seen[0] ? seen : "nothing");
        }
        msg[sizeof(msg) - 1] = '\0';
        pair_status(0, "pin", "error", msg);
        return;
    }
    wol_learn(s_data, s_tv.host);
    note_login(s_tv.host, 0);
    pair_status(1, "pin", "done", "Paired: the TV accepted the Hub");
}

/* ------------------------------------------------------------------------- commands ---- */

/* fake_sleep_state of gettvinfo: 1 on, 0 standby, -1 no answer */
static int power_state(void) {
    s_ev.tvinfo = -1;
    if (tv_publish("platform_service", "gettvinfo", "") != 0) return -1;
    uint64_t end = plg_mono_ms() + 4000;
    while (s_ev.tvinfo < 0 && s_tv.up && plg_mono_ms() < end) pump(100, NULL);
    return s_ev.tvinfo;
}

typedef struct { const char *name, *value; } map_t;
/* Remote keys (sendkey) */
static const map_t s_keys[] = {
    {"PowerToggle", "KEY_POWER"}, {"Power", "KEY_POWER"},
    {"Up", "KEY_UP"}, {"DirectionUp", "KEY_UP"}, {"Down", "KEY_DOWN"}, {"DirectionDown", "KEY_DOWN"},
    {"Left", "KEY_LEFT"}, {"DirectionLeft", "KEY_LEFT"}, {"Right", "KEY_RIGHT"}, {"DirectionRight", "KEY_RIGHT"},
    {"Select", "KEY_OK"}, {"OK", "KEY_OK"}, {"Enter", "KEY_OK"}, {"Back", "KEY_RETURNS"}, {"Return", "KEY_RETURNS"},
    {"Exit", "KEY_EXIT"}, {"Home", "KEY_HOME"}, {"Menu", "KEY_MENU"}, {"Settings", "KEY_MENU"},
    {"VolumeUp", "KEY_VOLUMEUP"}, {"VolumeDown", "KEY_VOLUMEDOWN"}, {"VolumeMute", "KEY_MUTE"}, {"Mute", "KEY_MUTE"},
    {"ChannelUp", "KEY_CHANNELUP"}, {"ChannelDown", "KEY_CHANNELDOWN"}, {"ChannelDot", "KEY_CHANNELDOT"},
    {"Play", "KEY_PLAY"}, {"Pause", "KEY_PAUSE"}, {"Stop", "KEY_STOP"}, {"FastForward", "KEY_FORWARDS"},
    {"Rewind", "KEY_BACK"}, {"Red", "KEY_RED"}, {"Green", "KEY_GREEN"}, {"Yellow", "KEY_YELLOW"}, {"Blue", "KEY_BLUE"},
    {"Subtitle", "KEY_SUBTITLE"}, {"Captions", "KEY_SUBTITLE"}, {"Info", "KEY_INFO"},
    {"Input", "KEY_INPUT"}, {"Source", "KEY_INPUT"}, {"Channel List", "KEY_CHLIST"}, {"ChannelList", "KEY_CHLIST"},
    {"Guide", "KEY_EPG"}, {"EPG", "KEY_EPG"}, {"Teletext", "KEY_TXT"}, {"Text", "KEY_TXT"}, {"Dash", "KEY_CHANNELDOT"},
    {"Audio Only", "KEY_AUDIO"}, {"AudioOnly", "KEY_AUDIO"}, {"PVR", "KEY_PVR"}, {"TimeShift", "KEY_TIMESHIFT"},
    {"0", "KEY_0"}, {"1", "KEY_1"}, {"2", "KEY_2"}, {"3", "KEY_3"}, {"4", "KEY_4"}, {"5", "KEY_5"}, {"6", "KEY_6"},
    {"7", "KEY_7"}, {"8", "KEY_8"}, {"9", "KEY_9"}, {NULL, NULL}
};
/* Inputs: the source ids of sourcelist on current firmware (older firmware takes "3" to "6"
 * for HDMI 1 to 4: Input:<id> sends any) */
static const map_t s_inputs[] = {
    {"HDMI 1", "HDMI1"}, {"HDMI1", "HDMI1"}, {"HDMI 2", "HDMI2"}, {"HDMI2", "HDMI2"}, {"HDMI 3", "HDMI3"},
    {"HDMI3", "HDMI3"}, {"HDMI 4", "HDMI4"}, {"HDMI4", "HDMI4"}, {"TV", "TV"}, {"InputTv", "TV"}, {"AV", "AVS"},
    {NULL, NULL}
};
/* Apps the TV may not list by these names: appId, name, url as the VIDAA app sends them */
static const struct { const char *key, *json; } s_known_apps[] = {
    {"netflix", "{\"appId\":\"1\",\"name\":\"Netflix\",\"url\":\"netflix\"}"},
    {"youtube", "{\"appId\":\"3\",\"name\":\"YouTube\",\"url\":\"youtube\"}"},
    {"prime", "{\"appId\":\"2\",\"name\":\"Prime Video\",\"url\":\"amazon\"}"},
    {"amazon", "{\"appId\":\"2\",\"name\":\"Prime Video\",\"url\":\"amazon\"}"},
    {"disney", "{\"appId\":\"295\",\"name\":\"Disney+\",\"url\":\"https://cd-dmgz.bamgrid.com/bbd/hisense_tv/index.html\"}"},
    {"tubi", "{\"appId\":\"216\",\"name\":\"tubi\",\"url\":\"https://ott-hisense.tubitv.com\"}"},
    {NULL, NULL}
};

static const char *lookup(const map_t *m, const char *name) {
    for (; m->name; m++) if (plg_streq(m->name, name)) return m->value;
    return NULL;
}

/* Held keys the TV should repeat: sent again on each repeat. Others act once. */
static int repeats(const char *k) {
    static const char *const r[] = { "KEY_UP", "KEY_DOWN", "KEY_LEFT", "KEY_RIGHT", "KEY_VOLUMEUP", "KEY_VOLUMEDOWN",
                                     "KEY_CHANNELUP", "KEY_CHANNELDOWN", "KEY_FORWARDS", "KEY_BACK", NULL };
    for (int i = 0; r[i]; i++) if (!strcmp(k, r[i])) return 1;
    return 0;
}

/* Sends one publish to host, connecting first; once more on a new session when the write fails */
static int send_to(const char *host, const char *service, const char *action, const char *payload) {
    for (int attempt = 0; attempt < 2; attempt++) {
        if (tv_connect(host) != 0) return -1;
        if (tv_publish(service, action, payload) == 0) return 0;
    }
    s_tv_rc = -1;
    return -1;
}

/* Waits ms, keeping the session serviced while it is up */
static void wait_ms(int ms) {
    uint64_t end = plg_mono_ms() + (uint64_t)(ms > 0 ? ms : 0);
    for (;;) {
        uint64_t now = plg_mono_ms();
        if (now >= end) return;
        int left = (int)(end - now);
        if (s_tls.fd >= 0) pump(left, NULL);
        else poll(NULL, 0, left);
    }
}

/* Audio only (KEY_AUDIO) blanks the panel over about a second; a key in that time is lost, and
 * the screen stays off when that key was meant to bring it back. So a key after KEY_AUDIO waits
 * until the TV is done. */
#ifndef AUDIO_SETTLE_MS
#define AUDIO_SETTLE_MS 1500
#endif
#define WAKE_GAP_MS 600
static uint64_t s_settle_until;

static int send_key(const char *host, const char *k) {
    uint64_t now = plg_mono_ms();
    if (s_settle_until > now) wait_ms((int)(s_settle_until - now));
    int r = send_to(host, "remote_service", "sendkey", k);
    if (r == 0 && strcmp(k, "KEY_AUDIO") == 0) s_settle_until = plg_mono_ms() + AUDIO_SETTLE_MS;
    return r;
}

/* The app of the TV's applist whose name (any case, spaces ignored) or appId is want, as the
 * launchapp payload in out. 0 when found. */
static int app_payload(const char *want, char *out, size_t out_sz) {
    char w[64];
    size_t n = 0;
    for (const char *p = want; *p && n < sizeof(w) - 1; p++) if (*p != ' ') w[n++] = *p;
    w[n] = '\0';
    if (!s_apps_ms || plg_mono_ms() - s_apps_ms > APPS_TTL_MS) {
        s_ev.apps = 0;
        if (tv_publish("ui_service", "applist", "") == 0) pump(4000, &s_ev.apps);
    }
    /* each object of the array: {"appId":"..","name":"..","url":"..",...} */
    for (const char *p = strchr(s_apps, '{'); p; p = strchr(p + 1, '{')) {
        const char *e = strchr(p, '}');
        if (!e) break;
        char obj[2048], name[96], cmp[96], id[32], url[1024], en[192], eu[1800];
        snprintf(obj, sizeof(obj), "%.*s", (int)(e - p + 1), p);
        json_get(obj, "name", name, sizeof(name));
        json_get(obj, "appId", id, sizeof(id));
        json_get(obj, "url", url, sizeof(url));
        size_t k = 0;
        for (const char *q = name; *q && k < sizeof(cmp) - 1; q++) if (*q != ' ') cmp[k++] = *q;
        cmp[k] = '\0';
        if (name[0] && (plg_streq(cmp, w) || (id[0] && strcmp(id, want) == 0))) {
            plg_json_escape(name, en, sizeof(en));
            plg_json_escape(url, eu, sizeof(eu));
            snprintf(out, out_sz, "{\"appId\":\"%s\",\"name\":\"%s\",\"url\":\"%s\"}", id, en, eu);
            return 0;
        }
        p = e;
    }
    for (int i = 0; s_known_apps[i].key; i++) {
        if (plg_prefix(w, s_known_apps[i].key)) {
            snprintf(out, out_sz, "%s", s_known_apps[i].json);
            return 0;
        }
    }
    return -1;
}

/* PowerOn and PowerOff send KEY_POWERON and KEY_POWEROFF, which do not toggle. They are in no
 * published key list, so a TV may not know them, and a key is a QoS 0 publish the TV does not
 * confirm. So the TV is asked for its state POWER_CHECK_MS later: in the wrong state it gets the key
 * once more, then the power key (a toggle, so only to a TV that says it is in the wrong state). That
 * also covers an amplifier or a player that switched the TV over HDMI-CEC in the meantime. */
#ifndef POWER_CHECK_MS
#define POWER_CHECK_MS 3000
#endif
static struct {
    int active, on, step;      /* step: 0 the key was sent, 1 sent again, 2 the power key was sent */
    uint64_t at;
    char host[64], mac[32];
} s_power;
static char s_toggle_host[64]; /* the TV that only the power key moved: it gets that one at once */

static void power_wol(const char *host, const char *mac) {
    if (wol_wake(s_data, host, mac, "", 0) != 0) {
        vlog("[-] " ID ": the MAC of %s is not known: set the MAC Address, or turn the TV on once while the plugin "
               "runs\n", host);
    } else {
        vlog("[*] " ID ": Wake-on-LAN sent to %s\n", host);
    }
}

static void power_send(int step) {
    const char *k = step == 2 ? "KEY_POWER" : s_power.on ? "KEY_POWERON" : "KEY_POWEROFF";
    vlog("[*] " ID ": Power%s: %s to %s\n", s_power.on ? "On" : "Off", k, s_power.host);
    if (send_key(s_power.host, k) != 0) vlog("[-] " ID ": %s not sent to %s\n", k, s_power.host);
    s_power.step = step;
    s_power.at = plg_mono_ms() + POWER_CHECK_MS;
    s_power.active = 1;
}

static void power(const char *host, const char *cmd, const char *mac) {
    int on = plg_streq(cmd, "PowerOn");
    if (plg_streq(cmd, "WakeOnLan")) {
        power_wol(host, mac);
        return;
    }
    s_power.active = 0;
    int rc = tv_connect(host);
    if (rc != 0) {
        if (rc == -2) vlog("[-] " ID ": %s: the TV does not accept the Hub: press Pair with TV in the device settings\n", cmd);
        if (on) power_wol(host, mac); /* else off the network: already off */
        if (rc == -1) s_tv_rc = 0;
        return;
    }
    s_power.on = on;
    snprintf(s_power.host, sizeof(s_power.host), "%s", host);
    snprintf(s_power.mac, sizeof(s_power.mac), "%s", mac);
    int state = power_state();
    if (state == on) {
        /* nothing to send; an "on" is looked at again, HDMI-CEC may be switching the TV off right now */
        vlog("[*] " ID ": %s is already %s\n", host, on ? "on" : "in standby");
        s_power.step = 0;
        s_power.at = plg_mono_ms() + POWER_CHECK_MS;
        s_power.active = on;
        return;
    }
    /* no answer: only a key that does not toggle can go out blind */
    power_send(state >= 0 && strcmp(s_toggle_host, host) == 0 ? 2 : 0);
}

/* The look at the TV after PowerOn or PowerOff, from the main loop */
static void power_check(void) {
    if (!s_power.active || plg_mono_ms() < s_power.at) return;
    const char *host = s_power.host;
    int state = -1;
    for (int i = 0; i < 2 && state < 0; i++) {
        if (tv_connect(host) != 0) break;
        state = power_state();
        if (state < 0) tv_close(); /* a dead session: once more on a new one */
    }
    s_power.active = 0;
    if (state == s_power.on || (state < 0 && !s_power.on)) {
        vlog("[+] " ID ": %s is %s\n", host, s_power.on ? "on" : "off");
        if (s_power.step == 2) snprintf(s_toggle_host, sizeof(s_toggle_host), "%s", host);
        return;
    }
    if (state < 0) {
        power_wol(host, s_power.mac);
        return;
    }
    if (s_power.step >= 2) {
        vlog("[-] " ID ": %s is still %s\n", host, state ? "on" : "in standby");
        s_toggle_host[0] = '\0';
        return;
    }
    vlog("[*] " ID ": %s is still %s: trying again\n", host, state ? "on" : "in standby");
    power_send(s_power.step + 1);
}

/* Each object {..} of a JSON array, flat (no nested object), into obj; NULL after the last.
 * Start with p = list. */
static const char *next_obj(const char *p, char *obj, size_t sz) {
    const char *b = strchr(p, '{'), *e = b ? strchr(b, '}') : NULL;
    if (!e) return NULL;
    snprintf(obj, sz, "%.*s", (int)(e - b + 1), b);
    return e + 1;
}

/* Whether name is a line of the newline-separated list (any case) */
static int in_lines(const char *list, const char *name) {
    size_t n = strlen(name);
    for (const char *l = list; *l; ) {
        size_t k = strcspn(l, "\n");
        if (k == n && strncasecmp(l, name, n) == 0) return 1;
        l += k + (l[k] ? 1 : 0);
    }
    return 0;
}

/* Refresh Apps: a command on the device for each input and installed app the TV lists
 * ("Input: <name the TV shows>", "App: <name>"), saved through the Hub's API; the ones an
 * earlier refresh added that the TV no longer lists are deleted. Off the remote: the user
 * puts the ones they want on buttons or in activities. */
static void refresh_apps(const char *host, const char *dev) {
    static char body[24576], names[8192], old[8192], obj[2048], resp[512];
    char a[96], b[96], c[96], name[128], en[256], ev[256], path[256], esc_dev[64];
    if (!dev[0] || strspn(dev, "0123456789abcdefABCDEF-_") != strlen(dev) || strlen(dev) > 40) {
        vlog("[-] " ID ": Refresh Apps: no device id from the Hub (firmware too old?)\n");
        return;
    }
    if (tv_connect(host) != 0) {
        vlog("[-] " ID ": Refresh Apps: %s did not answer\n", host);
        return;
    }
    s_ev.apps = s_ev.sources = 0;
    if (tv_publish("ui_service", "sourcelist", "") == 0) pump(REPLY_MS, &s_ev.sources);
    if (tv_publish("ui_service", "applist", "") == 0) pump(4000, &s_ev.apps);
    if (s_ev.apps) s_apps_ms = plg_mono_ms();
    if (!s_ev.apps && !s_ev.sources) {
        vlog("[-] " ID ": Refresh Apps: %s sent neither its inputs nor its apps\n", host);
        return;
    }
    snprintf(esc_dev, sizeof(esc_dev), "%s", dev);
    size_t o = (size_t)snprintf(body, sizeof(body), "{\"deviceId\":\"%s\",\"commands\":[", esc_dev);
    names[0] = '\0';
    size_t no = 0;
    int n_in = 0, n_app = 0;
    for (int pass = 0; pass < 2; pass++) {
        if (pass == 0 ? !s_ev.sources : !s_ev.apps) continue;
        for (const char *p = pass == 0 ? s_sources : s_apps; (p = next_obj(p, obj, sizeof(obj))); ) {
            if (pass == 0) {
                /* sourceid ("HDMI3"), and the name the TV shows for it: displayname
                 * ("Onkyo AVR"), else sourcename ("HDMI 3") */
                json_get(obj, "sourceid", a, sizeof(a));
                json_get(obj, "displayname", b, sizeof(b));
                json_get(obj, "sourcename", c, sizeof(c));
                if (!a[0]) continue;
                snprintf(name, sizeof(name), "Input: %s", b[0] ? b : c[0] ? c : a);
                plg_json_escape(name, en, sizeof(en));
                plg_json_escape(a, ev, sizeof(ev));
            } else {
                json_get(obj, "name", a, sizeof(a));
                if (!a[0]) continue;
                /* the TV lists some inputs as apps too ("TV Channels"): the input is enough */
                snprintf(name, sizeof(name), "Input: %s", a);
                if (in_lines(names, name)) continue;
                snprintf(name, sizeof(name), "App: %s", a);
                plg_json_escape(name, en, sizeof(en));
                plg_json_escape(a, ev, sizeof(ev));
            }
            if (in_lines(names, name)) continue;
            if (o + strlen(en) + strlen(ev) + 80 >= sizeof(body) || no + strlen(name) + 2 >= sizeof(names)) {
                vlog("[-] " ID ": Refresh Apps: list too long, the rest left out\n");
                pass = 2;
                break;
            }
            o += (size_t)snprintf(body + o, sizeof(body) - o, "%s{\"name\":\"%s\",\"raw\":\"PLUGIN:" ID ":%s%s\"}",
                                  (n_in + n_app) ? "," : "", en, pass == 0 ? "Input:" : "app:", ev);
            no += (size_t)snprintf(names + no, sizeof(names) - no, "%s\n", name);
            if (pass == 0) n_in++; else n_app++;
        }
    }
    snprintf(body + o, sizeof(body) - o, "]}");
    int code = plg_http(HUB_API_HOST, HUB_API_PORT, "POST", "/api/commands-batch", "Content-Type: application/json\r\n",
                        body, resp, sizeof(resp), 8000);
    char ok[8];
    json_get(resp, "ok", ok, sizeof(ok));
    if (code != 200 || strcmp(ok, "true") != 0) {
        vlog("[-] " ID ": Refresh Apps: the Hub did not save the commands (HTTP %d)\n", code);
        return;
    }
    /* what an earlier refresh added that the TV no longer lists */
    int gone = 0;
    snprintf(path, sizeof(path), "%s/commands-%s", s_data, dev);
    if (plg_read_file(path, old, sizeof(old)) < 0) old[0] = '\0';
    for (const char *l = old; *l; ) {
        size_t k = strcspn(l, "\n");
        if (k && k < sizeof(name)) {
            snprintf(name, sizeof(name), "%.*s", (int)k, l);
            if (!in_lines(names, name)) {
                char del[400];
                plg_json_escape(name, en, sizeof(en));
                snprintf(del, sizeof(del), "{\"deviceId\":\"%s\",\"name\":\"%s\"}", esc_dev, en);
                if (plg_http(HUB_API_HOST, HUB_API_PORT, "POST", "/api/command-delete", "Content-Type: application/json\r\n",
                             del, resp, sizeof(resp), 5000) == 200) gone++;
            }
        }
        l += k + (l[k] ? 1 : 0);
    }
    plg_write_file(path, names, 0600);
    vlog("[*] " ID ": Refresh Apps: %d inputs and %d apps on device %s, %d removed\n", n_in, n_app, dev, gone);
}

/* Diag: the recent log lines into the pairing status file, which POST /api/plugins/pair with
 * "action": "status" returns (the Hub's API serves no plugin log) */
static void diag(void) {
    static char text[4000], esc[3600], lines[3400];
    size_t o = 0;
    int n = s_log_n < 40 ? s_log_n : 40;
    lines[0] = '\0';
    for (int i = 0; i < n; i++) {
        const char *l = s_log[(s_log_n - n + i) % 40];
        if (o + strlen(l) + 4 >= sizeof(lines)) { /* keep the newest that fit */
            memmove(lines, lines + o / 2, o - o / 2 + 1);
            o -= o / 2;
        }
        o += (size_t)snprintf(lines + o, sizeof(lines) - o, "%s%s", o ? " | " : "", l);
    }
    plg_json_escape(lines, esc, sizeof(esc));
    snprintf(text, sizeof(text), "{\"ok\": true, \"action\": \"diag\", \"stage\": \"diag\", \"connected\": %s, "
             "\"message\": \"%s\"}\n", s_tv.up ? "true" : "false", esc);
    char path[128];
    mkdir("/tmp/plugins", 0755);
    snprintf(path, sizeof(path), "/tmp/plugins/%s.status", ID);
    plg_write_file(path, text, 0644);
}

static void handle(const char *buf) {
    plg_msg_t m;
    plg_parse(buf, &m);
    certs_from_config(buf);
    if (plg_streq(m.action, "start_pair") || plg_streq(m.action, "start")) {
        start_pair(m.host);
        return;
    }
    if (plg_streq(m.action, "finish_pair") || plg_streq(m.action, "pin")) {
        char pin[16];
        plg_json_str(buf, "pin", pin, sizeof(pin));
        finish_pair(pin);
        return;
    }
    if (plg_streq(m.command, "Diag") && plg_once(&m)) {
        diag();
        return;
    }
    if (m.stale || !m.command[0] || !m.host[0]) return;
    const char *cmd = m.command;
    if (plg_streq(cmd, "Refresh Apps")) {
        if (plg_once(&m)) {
            char dev[48];
            plg_json_str(buf, "device_id", dev, sizeof(dev));
            refresh_apps(m.host, dev);
        }
        return;
    }
    char payload[2200];

    /* Audio only as a state, not a toggle: "Audio Only On" first wakes the screen (any key does),
     * so KEY_AUDIO always lands on a lit screen and blanks it; "Screen On" is that wake key */
    if (plg_streq(cmd, "Audio Only On") || plg_streq(cmd, "AudioOnlyOn")) {
        if (!plg_once(&m)) return;
        if (send_key(m.host, "KEY_INFO") != 0) { vlog("[-] " ID ": Audio Only On: %s did not answer\n", m.host); return; }
        wait_ms(WAKE_GAP_MS);
        if (send_key(m.host, "KEY_AUDIO") != 0) vlog("[-] " ID ": Audio Only On: KEY_AUDIO not sent\n");
        return;
    }
    if (plg_streq(cmd, "Screen On") || plg_streq(cmd, "ScreenOn")) {
        if (plg_once(&m) && send_key(m.host, "KEY_INFO") != 0) vlog("[-] " ID ": Screen On: %s did not answer\n", m.host);
        return;
    }

    const char *k = lookup(s_keys, cmd);
    if (!k && plg_prefix(cmd, "KEY_")) k = cmd;
    if (k) {
        if (m.is_release || (m.is_repeat && !repeats(k))) return;
        if (plg_prefix(k, "KEY_POWER")) s_power.active = 0; /* the user switches the TV: no check undoes it */
        if (send_key(m.host, k) == 0) return;
        if (strcmp(k, "KEY_POWER") == 0 && !m.is_repeat) {
            /* off the network: the power key can only mean on */
            char mac[32];
            plg_json_str(buf, "mac", mac, sizeof(mac));
            if (wol_wake(s_data, m.host, mac, "", 0) == 0) {
                vlog("[*] " ID ": %s is off the network: Wake-on-LAN sent\n", m.host);
                if (s_tv_rc == -1) s_tv_rc = 0;
            }
            else vlog("[-] " ID ": %s is off the network and its MAC is not known\n", m.host);
            return;
        }
        vlog("[-] " ID ": %s not sent to %s\n", k, m.host);
        return;
    }
    if (!plg_once(&m)) return; /* everything below acts once per button */

    char mac[32];
    plg_json_str(buf, "mac", mac, sizeof(mac));
    const char *in = lookup(s_inputs, cmd);
    if (plg_streq(cmd, "Disconnect")) {
        if (s_tv.up) vlog("[*] " ID ": disconnected from %s\n", s_tv.host);
        tv_close();
    } else if (plg_streq(cmd, "Connect")) {
        if (tv_connect(m.host) != 0) vlog("[-] " ID ": Connect to %s failed\n", m.host);
    } else if (plg_streq(cmd, "PowerOn") || plg_streq(cmd, "PowerOff") || plg_streq(cmd, "WakeOnLan")) {
        power(m.host, cmd, mac);
    } else if (in || plg_prefix(cmd, "Input:") || plg_prefix(cmd, "source:")) {
        char esc[96];
        plg_json_escape(in ? in : strchr(cmd, ':') + 1, esc, sizeof(esc));
        snprintf(payload, sizeof(payload), "{\"sourceid\":\"%s\"}", esc);
        if (send_to(m.host, "ui_service", "changesource", payload) != 0) vlog("[-] " ID ": input not changed on %s\n", m.host);
    } else if (plg_streq(cmd, "Volume")) {
        snprintf(payload, sizeof(payload), "%ld", m.value < 0 ? 0 : m.value > 100 ? 100 : m.value);
        send_to(m.host, "platform_service", "changevolume", payload);
    } else if (plg_prefix(cmd, "app:") || plg_prefix(cmd, "launch:")) {
        const char *app = strchr(cmd, ':') + 1;
        if (tv_connect(m.host) != 0) return;
        if (app_payload(app, payload, sizeof(payload)) != 0) {
            vlog("[-] " ID ": %s has no app '%s'\n", m.host, app);
            return;
        }
        if (tv_publish("ui_service", "launchapp", payload) != 0) vlog("[-] " ID ": app '%s' not launched\n", app);
    } else if (plg_prefix(cmd, "mqtt:")) {
        /* mqtt:<service>/<action> [payload], e.g. mqtt:ui_service/changesource {"sourceid":"HDMI2"} */
        char svc[64], act[96];
        const char *p = cmd + 5;
        size_t sl = strcspn(p, "/"), al;
        if (!p[sl]) return;
        snprintf(svc, sizeof(svc), "%.*s", (int)(sl < sizeof(svc) ? sl : sizeof(svc) - 1), p);
        p += sl + 1;
        al = strcspn(p, " ");
        snprintf(act, sizeof(act), "%.*s", (int)(al < sizeof(act) ? al : sizeof(act) - 1), p);
        send_to(m.host, svc, act, p[al] ? p + al + 1 : "");
    } else {
        vlog("[-] " ID ": unknown command '%s'\n", cmd);
    }
}

/* A command, then the reply the Hub may wait for: a TV that refuses the login or does not answer
 * is a failed step there, not silence */
static void handle_reply(int fd, const char *buf) {
    plg_msg_t m;
    plg_parse(buf, &m);
    s_tv_rc = 0;
    handle(buf);
    if (!m.id[0] || !m.command[0]) return;
    plg_reply(fd, &m, s_tv_rc == 0, s_tv_rc == 0 ? NULL : s_tv_rc == -2 ? "TV pairing lost: press Pair with TV again"
                                                                     : "the TV does not answer");
    /* the TV may have switched: look at it soon */
    if (!m.is_repeat && (strncmp(m.command, "Power", 5) == 0 || plg_prefix(m.command, "KEY_POWER"))) {
        poll_soon(m.host, 1500, 0);
    }
}

/* ---------------------------------------------------------------------- device state ---- */

static struct tv_state s_found[MAX_TVS];
static int s_nfound;

static int copy_str(const char *obj, const char *key, char *out, size_t sz) {
    size_t n;
    const char *v = json_val(obj, key, &n);
    if (!v || n < 3 || n - 2 >= sz || memchr(v, '\\', n)) return -1;
    snprintf(out, sz, "%.*s", (int)(n - 2), v + 1);
    return 0;
}

static int device_state_source(const char *obj) {
    char v[48];
    struct tv_state t = { .power = -1 };
    if (copy_str(obj, "plugin", v, sizeof(v)) != 0 || strcmp(v, ID) != 0) return 0;
    if (copy_str(obj, "stateSource", v, sizeof(v)) != 0 || strcmp(v, "plugin") != 0) return 0;
    if (copy_str(obj, "id", t.id, sizeof(t.id)) != 0 || copy_str(obj, "host", t.host, sizeof(t.host)) != 0) return 0;
    for (int i = 0; i < s_ntvs; i++) {
        if (strcmp(s_tvs[i].id, t.id) == 0 && strcmp(s_tvs[i].host, t.host) == 0) t = s_tvs[i];
    }
    s_found[s_nfound++] = t;
    return s_nfound == MAX_TVS;
}

/* The devices to report, read again when devices.json changed */
static void tvs_load(void) {
    static struct stat last;
    struct stat st;
    if (stat(VIDAA_DEVICES_JSON, &st) != 0) return;
    if (st.st_mtime == last.st_mtime && st.st_size == last.st_size && st.st_ino == last.st_ino) return;
    last = st;
    s_nfound = 0;
    each_device(device_state_source);
    memcpy(s_tvs, s_found, sizeof(s_tvs));
    if (s_nfound != s_ntvs) vlog("[*] " ID ": reporting the state of %d TV(s) to the Hub\n", s_nfound);
    s_ntvs = s_nfound;
    s_report_at = 0;
}

static void tv_poll(struct tv_state *t) {
    s_quiet = 1;
    int rc = tv_connect(t->host), p = -1;
    if (rc == 0) {
        p = power_state();
        if (p < 0) tv_close(); /* a dead session: a new login next time */
    }
    s_quiet = 0;
    if (rc == -1) p = 0; /* off the network: off */
    if (p != t->power) s_report_at = 0;
    t->power = rc == -2 ? -1 : p;
    t->last = plg_mono_ms();
    t->next = t->last + (rc == -2 ? STATE_LOST_MS : rc == -1 ? STATE_OFF_MS : STATE_MS);
}

/* Power of each TV to the Hub: on, or off (in standby or off the network). A TV that does not
 * accept the Hub's login is not available, which is how the Hub and Home Assistant see that it
 * has to be paired again. */
static void state_report(int fd) {
    static uint64_t session, seq, last;
    uint64_t now = plg_mono_ms();
    static uint64_t looked;
    if (!looked || now - looked >= 2000) {
        looked = now;
        tvs_load();
    }
    if (!s_ntvs || s_power.active) return;
    int pairing = s_pair.host[0] && now - s_pair.at < PAIR_MS; /* a poll would end its session */
    for (int i = 0; i < s_ntvs && !pairing; i++) {
        if (now < s_tvs[i].next) continue;
        tv_poll(&s_tvs[i]);
        break; /* one per round: keys go in between */
    }
    now = plg_mono_ms();
    if (now < s_report_at || (last && now - last < 1100)) return;
    for (int i = 0; i < s_ntvs; i++) if (!s_tvs[i].next) return; /* not looked at yet */
    char states[1024];
    size_t o = 0;
    for (int i = 0; i < s_ntvs; i++) {
        const struct tv_state *t = &s_tvs[i];
        o += (size_t)snprintf(states + o, sizeof(states) - o, "%s{\"device\":\"%s\",\"available\":%s,\"power\":\"%s\"}",
                              i ? "," : "[", t->id, t->lost ? "false" : "true",
                              t->lost || t->power < 0 ? "unknown" : t->power ? "on" : "off");
    }
    snprintf(states + o, sizeof(states) - o, "]");
    if (!session) session = (uint64_t)time(NULL) * 1000ULL;
    last = now;
    s_report_at = now + 15000;
    plg_state_send(fd, ID, session, ++seq, states);
}

/* Every REFRESH_CHECK_MS: tokens of a paired TV that end soon are renewed while the TV answers,
 * so a TV left alone for weeks does not need pairing again */
static void refresh_due(void) {
    DIR *d = opendir(s_data);
    if (!d) return;
    struct dirent *e;
    long long now = (long long)time(NULL);
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "session-", 8) != 0 || strstr(e->d_name, ".tmp")) continue;
        const char *host = e->d_name + 8;
        if (!plg_host_name_ok(host)) continue;
        session_t ss;
        if (session_load(host, &ss) != 0) continue;
        int due = ss.access_until && now > ss.access_until - REFRESH_MARGIN_S &&
                  (!ss.refresh_until || now < ss.refresh_until);
        memset(&ss, 0, sizeof(ss));
        if (!due || (s_tv.up && strcmp(s_tv.host, host) == 0)) continue;
        vlog("[*] " ID ": tokens of %s end soon: renewing\n", host);
        if (tv_connect(host) == 0) tv_close();
    }
    closedir(d);
}

/* An idle session is checked with a ping; one the TV stopped answering is closed */
static void keepalive(void) {
    if (!s_tv.up) return;
    uint64_t now = plg_mono_ms();
    if (s_tv.ping_ms && now - s_tv.ping_ms > PING_WAIT_MS) {
        vlog("[*] " ID ": %s stopped answering\n", s_tv.host);
        poll_soon(s_tv.host, 1000, STATE_GAP_MS);
        tv_close();
    } else if (!s_tv.ping_ms && now - s_tv.last_tx > PING_IDLE_MS && now - s_tv.last_rx > PING_IDLE_MS) {
        if (mq_send(0xC0, NULL, 0) == 0) s_tv.ping_ms = now;
    }
}

int main(int argc, char **argv) {
    char path[128];
    int fd = plg_open(argc, argv, ID, path, sizeof(path));
    if (fd < 0) return 1;
#ifdef VIDAA_DATA_DIR
    s_data = VIDAA_DATA_DIR;
    mkdir(s_data, 0700);
#else
    s_data = plg_data_dir(ID);
#endif
    static char buf[16384];
    uint64_t next_refresh = plg_mono_ms() + 60000;
    while (plg_running) {
        struct pollfd pfd[2] = { { .fd = fd, .events = POLLIN }, { .fd = s_tls.fd, .events = POLLIN } };
        int pr = tls_pending(&s_tls) ? 1 : poll(pfd, 2, s_power.active ? 200 : 1000);
        if (pr < 0 && errno != EINTR) break;
        if (s_tls.fd >= 0 && (tls_pending(&s_tls) || (pfd[1].revents & (POLLIN | POLLHUP | POLLERR)))) pump(0, NULL);
        if (pr > 0 && (pfd[0].revents & POLLIN) && plg_recv(fd, buf, sizeof(buf), 0) > 0) handle_reply(fd, buf);
        power_check();
        state_report(fd);
        keepalive();
        if (plg_mono_ms() > next_refresh) {
            next_refresh = plg_mono_ms() + REFRESH_CHECK_MS;
            refresh_due();
        }
    }
    tv_close();
    close(fd);
    unlink(path);
    vlog("[*] " ID ": stopped\n");
    return 0;
}

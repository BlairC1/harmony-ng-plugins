/* Onkyo / Integra / Pioneer (2016+) receivers over eISCP (TCP 60128).
 *
 * Why a plugin and not a TCP device: the Hub sends a TCP device's command once per press, and a
 * held key repeats nothing. Here volume, levels, tuning and the menu arrows repeat while the
 * remote's key is held (press, then each repeat the Hub sends every 300 ms); everything else acts
 * once per press.
 *
 * Commands: the names in s_cmds (PowerOn, VolumeUp, InputGame, ModeStereo, ...), "Volume" with a
 * value (the receiver's own volume step, sent as MVL<hex>: on models with 0.5 dB steps the
 * display shows half of it), and "iscp:<command>" for any other ISCP command as written
 * ("iscp:SLI2B", "iscp:DSSC01"). A raw command repeats when held when it is one of the levels,
 * tuning or arrows below ("iscp:MVLUP1" too).
 *
 * One TCP connection, opened on the first command and kept open, as Home Assistant's Onkyo
 * integration does: the receiver's network module takes only a few clients, and a new connection
 * for every burst of key presses (a TCP device's, or this plugin's before 1.1.0, closed after 15 s
 * without a key) left the TX-RZ30's network part hung ("Please wait" in Setup) until a power cycle.
 * It is opened again on the next command when the receiver drops it; TCP keepalive notices a
 * receiver that went away without closing it. What the receiver sends back is read and dropped. */
#include "plugin.h"

#define ID "onkyo-avr"
#define EISCP_PORT 60128
#define CONNECT_MS 1500
#define KEEPALIVE_IDLE_S 60   /* TCP keepalive: first probe after 60 s quiet, then every 10 s, 3 tries */

static int s_fd = -1;
static char s_host[64];
static int s_port;

/* Hub command name -> ISCP command (without "!1" and the end of line) */
static const struct { const char *name, *iscp; } s_cmds[] = {
    {"PowerOn", "PWR01"}, {"PowerOff", "PWR00"},
    {"VolumeUp", "MVLUP"}, {"VolumeDown", "MVLDOWN"},
    {"MuteToggle", "AMTTG"}, {"Mute", "AMTTG"}, {"VolumeMute", "AMTTG"}, {"MuteOn", "AMT01"}, {"MuteOff", "AMT00"},
    {"InputCable", "SLI01"}, {"InputGame", "SLI02"}, {"InputAux", "SLI03"}, {"InputPC", "SLI05"},
    {"InputBluRay", "SLI10"}, {"InputStrmBox", "SLI11"}, {"InputTV", "SLI12"}, {"InputPhono", "SLI22"},
    {"InputCd", "SLI23"}, {"InputFm", "SLI24"}, {"InputTuner", "SLI24"}, {"InputAm", "SLI25"},
    {"InputNetwork", "SLI2B"}, {"InputBluetooth", "SLI2E"}, {"InputNext", "SLIUP"}, {"InputPrevious", "SLIDOWN"},
    {"ModeStereo", "LMD00"}, {"ModeDirect", "LMD01"}, {"ModeThx", "LMD04"}, {"ModeAllChStereo", "LMD0C"},
    {"ModePureAudio", "LMD11"}, {"ModeStraightDecode", "LMD40"}, {"ModeDolbySurround", "LMD80"},
    {"ModeDtsNeuralX", "LMD82"}, {"ModeMovie/Tv", "LMDMOVIE"}, {"ModeMusic", "LMDMUSIC"}, {"ModeGame", "LMDGAME"},
    {"ModeNext", "LMDUP"}, {"ModePrevious", "LMDDOWN"},
    {"Setup", "OSDMENU"}, {"Menu", "OSDMENU"}, {"QuickMenu", "OSDQUICK"}, {"Home", "OSDHOME"},
    {"DirectionUp", "OSDUP"}, {"DirectionDown", "OSDDOWN"}, {"DirectionLeft", "OSDLEFT"},
    {"DirectionRight", "OSDRIGHT"}, {"OK", "OSDENTER"}, {"Select", "OSDENTER"}, {"Return", "OSDEXIT"},
    {"Back", "OSDEXIT"}, {"AudioMenu", "OSDAUDIO"}, {"VideoMenu", "OSDVIDEO"},
    {"Dimmer", "DIMDIM"}, {"Sleep", "SLPUP"}, {"Display", "DIFTG"}, {"AudioSelect", "SLAUP"},
    {"HdmiOutMain", "HDO01"}, {"HdmiOutSub", "HDO02"}, {"HdmiOutBoth", "HDO03"}, {"HdmiOutNext", "HDOUP"},
    {"Play", "NTCPLAY"}, {"Pause", "NTCPAUSE"}, {"PlayPause", "NTCP/P"}, {"Stop", "NTCSTOP"},
    {"NextTrack", "NTCTRUP"}, {"PreviousTrack", "NTCTRDN"}, {"Repeat", "NTCREPEAT"},
    {"PresetNext", "PRSUP"}, {"PresetPrev", "PRSDOWN"}, {"TuneUp", "TUNUP"}, {"TuneDown", "TUNDOWN"},
    {"SubwooferUp", "SWLUP"}, {"SubwooferDown", "SWLDOWN"}, {"CenterUp", "CTLUP"}, {"CenterDown", "CTLDOWN"},
    {"LateNight", "LTNUP"}, {"MusicOptimizer", "MOTTG"},
    {"DiracSlot1", "DSSC01"}, {"DiracSlot2", "DSSC02"}, {"DiracSlot3", "DSSC03"}, {"DiracOff", "DSSC00"},
};

/* Held keys that repeat: levels, tuning and the menu arrows (not input or mode UP: those cycle) */
static int repeats(const char *iscp) {
    static const char *const p[] = {"MVLUP", "MVLDOWN", "SWLUP", "SWLDOWN", "CTLUP", "CTLDOWN",
                                    "TUNUP", "TUNDOWN", "OSDUP", "OSDDOWN", "OSDLEFT", "OSDRIGHT"};
    for (size_t i = 0; i < sizeof(p) / sizeof(p[0]); i++)
        if (strncmp(iscp, p[i], strlen(p[i])) == 0) return 1;
    return 0;
}

static void link_close(const char *why) {
    if (s_fd < 0) return;
    close(s_fd);
    s_fd = -1;
    if (why) printf("[*] " ID ": connection to %s closed (%s)\n", s_host, why);
}

/* Read and drop what the receiver sent; 0 while the link is up */
static int link_drain(void) {
    char junk[512];
    for (;;) {
        ssize_t n = recv(s_fd, junk, sizeof(junk), MSG_DONTWAIT);
        if (n > 0) continue;
        if (n == 0) return -1;
        return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
    }
}

static int link_open(const char *host, int port) {
    if (s_fd >= 0 && (strcmp(host, s_host) != 0 || port != s_port)) link_close("other address");
    if (s_fd >= 0 && link_drain() != 0) link_close("dropped by the receiver");
    if (s_fd >= 0) return 0;
    s_fd = plg_tcp_connect(host, port, CONNECT_MS);
    if (s_fd < 0) {
        printf("[-] " ID ": no connection to %s:%d\n", host, port);
        return -1;
    }
    int on = 1, idle = KEEPALIVE_IDLE_S, intvl = 10, cnt = 3;
    setsockopt(s_fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
    setsockopt(s_fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(s_fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    setsockopt(s_fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
    snprintf(s_host, sizeof(s_host), "%s", host);
    s_port = port;
    printf("[*] " ID ": connected to %s:%d\n", host, port);
    return 0;
}

/* One eISCP packet: header "ISCP", header size 16, data size, version 1; data "!1<cmd>\r" */
static int send_iscp(const char *host, int port, const char *iscp) {
    unsigned char pkt[160];
    size_t len = strlen(iscp);
    if (len == 0 || len > 120) return -1;
    size_t dlen = len + 3;
    memcpy(pkt, "ISCP", 4);
    pkt[4] = 0; pkt[5] = 0; pkt[6] = 0; pkt[7] = 16;
    pkt[8] = (unsigned char)(dlen >> 24); pkt[9] = (unsigned char)(dlen >> 16);
    pkt[10] = (unsigned char)(dlen >> 8); pkt[11] = (unsigned char)dlen;
    pkt[12] = 1; pkt[13] = 0; pkt[14] = 0; pkt[15] = 0;
    pkt[16] = '!'; pkt[17] = '1';
    memcpy(pkt + 18, iscp, len);
    pkt[18 + len] = '\r';
    for (int attempt = 0; attempt < 2; attempt++) {
        if (link_open(host, port) != 0) return -1;
        if (plg_send_all(s_fd, pkt, 16 + dlen) == 0) {
            return 0;
        }
        link_close("send failed"); /* a link the receiver closed: once more on a new one */
    }
    return -1;
}

static const char *lookup(const char *name) {
    for (size_t i = 0; i < sizeof(s_cmds) / sizeof(s_cmds[0]); i++)
        if (plg_streq(name, s_cmds[i].name)) return s_cmds[i].iscp;
    return NULL;
}

static void handle(const char *buf) {
    plg_msg_t m;
    plg_parse(buf, &m);
    int port = (int)plg_json_int(buf, "port", EISCP_PORT);
    if (port <= 0 || port > 65535) port = EISCP_PORT;

    if (plg_streq(m.action, "start_pair")) {
        int ok = m.host[0] && link_open(m.host, port) == 0;
        plg_status(ID, ok, "start_pair", ok ? "done" : "error",
                   ok ? "Receiver found" : "No answer on port 60128: check the address and Network Standby", "");
        return;
    }
    if (m.stale || !m.command[0] || !m.host[0]) return;

    char iscp[128];
    if (plg_prefix(m.command, "iscp:")) {
        snprintf(iscp, sizeof(iscp), "%.120s", m.command + 5);
    } else if (plg_streq(m.command, "Volume")) {
        if (!plg_once(&m)) return;
        long v = m.value < 0 ? 0 : m.value > 200 ? 200 : m.value;
        snprintf(iscp, sizeof(iscp), "MVL%02lX", v);
    } else {
        const char *c = lookup(m.command);
        if (!c) {
            printf("[-] " ID ": unknown command %s (use iscp:<command> for others)\n", m.command);
            return;
        }
        snprintf(iscp, sizeof(iscp), "%s", c);
    }
    if (m.is_release || (m.is_repeat && !repeats(iscp))) return;
    if (send_iscp(m.host, port, iscp) != 0) printf("[-] " ID ": %s not sent to %s\n", iscp, m.host);
}

int main(int argc, char **argv) {
    char path[128];
    int fd = plg_open(argc, argv, ID, path, sizeof(path));
    if (fd < 0) return 1;
    char buf[4096];
    while (plg_running) {
        int r = plg_recv(fd, buf, sizeof(buf), 1000);
        if (r < 0) break;
        if (r > 0) handle(buf);
        if (s_fd >= 0) {
            if (link_drain() != 0) link_close("dropped by the receiver");
        }
    }
    link_close(NULL);
    close(fd);
    unlink(path);
    printf("[*] " ID ": stopped\n");
    return 0;
}

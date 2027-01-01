#!/usr/bin/env python3
"""hisense-vidaa against a fake VIDAA TV: an MQTT 3.1.1 broker over mutual TLS on 127.0.0.1
(VIDAA_PORT) that wants the client certificate, checks the time-based login, shows a 4-digit
code, issues and refreshes tokens, and answers gettvinfo, applist and the commands.
Usage: test_fake_vidaa.py <bin> <work>"""
import hashlib, http.server, json, os, queue, socket, ssl, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts'))
from fake_ws import Plugin, check, failures, make_cert, wait_for  # noqa: E402

BIN, WORK = sys.argv[1], sys.argv[2]
PORT = int(os.environ.get('VIDAA_PORT', '36669'))
HOST = '127.0.0.1'
CODE = 4321
XOR = 0x569814772b03a968
PATTERN = '38D65DC30F45109A369A86FCE866A85B'


def md5(s):
    return hashlib.md5(s.encode()).hexdigest().upper()


def modern_password(ts):
    rem = sum(int(d) for d in str(ts)) % 10
    return md5('%d$%s' % (ts, md5('his%dh!i@s#$v%%i^d&a*a' % rem)[:6]))


class TV:
    on = True
    discrete = True      # knows KEY_POWERON and KEY_POWEROFF
    lose_keys = 0        # so many power keys get lost
    tokens = {'access': None, 'refresh': None}
    issued = 0
    logins = []          # (client, user, kind) of accepted CONNECTs
    refused = 0
    published = queue.Queue()   # (action, payload) from the plugin
    pings = 0
    conns = []
    bad_topics = []
    apps = [{'appId': '7', 'name': 'Plex', 'url': 'plex', 'httpIcon': 'http://x/plex.png'},
            {'appId': '12', 'name': 'ABC iview', 'url': 'https://iview'},
            {'appId': '40', 'name': 'Onkyo AVR', 'url': 'source'}]
    sources = [{'sourceid': 'TV', 'sourcename': 'TV', 'displayname': 'TV', 'is_signal': '1'},
               {'sourceid': 'HDMI3', 'sourcename': 'HDMI 3', 'displayname': 'Onkyo AVR', 'is_signal': '0'},
               {'sourceid': 'HDMI4', 'sourcename': 'HDMI 4', 'displayname': '', 'is_signal': '0'}]


class Hub:
    """The Hub's commands-batch and command-delete routes, as the plugin calls them on loopback"""
    commands = {}   # deviceId -> {name: raw}
    calls = []


class HubHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])) or b'{}')
        Hub.calls.append((self.path, body))
        cmds = Hub.commands.setdefault(body.get('deviceId'), {})
        if self.path == '/api/commands-batch':
            for c in body['commands']:
                cmds[c['name']] = c['raw']
            out = {'ok': True, 'count': len(body['commands'])}
        elif self.path == '/api/command-delete':
            out = {'ok': cmds.pop(body['name'], None) is not None}
        else:
            self.send_response(404)
            self.end_headers()
            return
        data = json.dumps(out, separators=(', ', ': ')).encode()
        self.send_response(200)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def enc_len(n):
    out = b''
    while True:
        b = n % 128
        n //= 128
        out += bytes([b | 128 if n else b])
        if not n:
            return out


def mstr(s):
    b = s.encode()
    return len(b).to_bytes(2, 'big') + b


def publish(conn, topic, payload):
    body = mstr(topic) + (payload.encode() if isinstance(payload, str) else json.dumps(payload).encode())
    conn.sendall(b'\x30' + enc_len(len(body)) + body)


def read_exact(f, n):
    b = f.read(n)
    if len(b) != n:
        raise EOFError
    return b


def serve(raw):
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*make_cert(WORK, 'tv'))
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=os.path.join(WORK, 'vidaa_client.pem'))
        s = ctx.wrap_socket(raw, server_side=True)
    except (ssl.SSLError, OSError):
        raw.close()
        return
    TV.conns.append(s)
    f = s.makefile('rb')
    client = None
    try:
        while True:
            h = read_exact(f, 1)[0]
            n, mul = 0, 1
            while True:
                c = read_exact(f, 1)[0]
                n += (c & 127) * mul
                mul *= 128
                if not c & 128:
                    break
            body = read_exact(f, n) if n else b''
            t = h >> 4
            if t == 1:   # CONNECT: client id, user name, password
                o = 10

                def field():
                    nonlocal o
                    ln = int.from_bytes(body[o:o + 2], 'big')
                    v = body[o + 2:o + 2 + ln].decode()
                    o += 2 + ln
                    return v
                cid, user, pw = field(), field(), field()
                uuid = cid.split('$')[0]
                kind = None
                if cid != '%s$his$%s_vidaacommon_001' % (uuid, md5('%s$%s' % (PATTERN, uuid))[:6]):
                    kind = None
                elif pw and pw == TV.tokens['access']:
                    kind = 'access'
                elif pw and pw == TV.tokens['refresh']:
                    kind = 'refresh'
                else:
                    ts = int(user.split('$')[1]) ^ XOR
                    if abs(ts - time.time()) < 120 and pw == modern_password(ts):
                        kind = 'login'
                if kind:
                    client = cid
                    TV.logins.append((cid, user, kind))
                    s.sendall(b'\x20\x02\x00\x00')
                else:
                    TV.refused += 1
                    s.sendall(b'\x20\x02\x00\x05')
                    s.close()
                    return
            elif t == 8:  # SUBSCRIBE
                s.sendall(b'\x90\x03' + body[:2] + b'\x00')
            elif t == 12:  # PINGREQ
                TV.pings += 1
                s.sendall(b'\xd0\x00')
            elif t == 14:
                s.close()
                return
            elif t == 3:
                ln = int.from_bytes(body[:2], 'big')
                topic = body[2:2 + ln].decode()
                payload = body[2 + ln:].decode()
                # the exact topics the TV listens on: /remoteapp/tv/<service>/<client>/actions/<a>,
                # and /remoteapp/tv/platform_service/<client>/data/gettoken
                parts = topic.split('/')
                if parts[:3] != ['', 'remoteapp', 'tv'] or parts[4] != client or len(parts) != 7 or \
                        parts[5] not in ('actions', 'data') or (parts[5] == 'data') != (parts[6] == 'gettoken'):
                    TV.published.put(('bad-topic', topic))
                    TV.bad_topics.append(topic)
                    continue
                action = parts[6] if parts[5] == 'actions' else 'data/' + parts[6]
                TV.published.put((action, payload))
                mob = '/remoteapp/mobile/%s/' % client
                if action == 'vidaa_app_connect':
                    publish(s, mob + 'ui_service/data/authentication', '')
                    publish(s, mob + 'ui_service/data/vidaa_app_connect', {'connect_result': 1})
                elif action == 'authenticationcode':
                    publish(s, mob + 'ui_service/data/authenticationcode',
                            {'result': 1 if json.loads(payload)['authNum'] == CODE else 0})
                elif action == 'data/gettoken':
                    rt = json.loads(payload)['refreshtoken']
                    if rt == '' or rt == TV.tokens['refresh']:
                        TV.issued += 1
                        # long tokens (JWT-like), and the JSON spaced around the colons
                        TV.tokens = {'access': 'AT%d.' % TV.issued + 'a' * 1100, 'refresh': 'RT%d.' % TV.issued + 'r' * 1100}
                        publish(s, mob + 'platform_service/data/tokenissuance', json.dumps({
                            'accesstoken': TV.tokens['access'], 'refreshtoken': TV.tokens['refresh'],
                            'accesstoken_duration_day': 7, 'refreshtoken_duration_day': 30},
                            separators=(', ', ' : ')))
                elif action == 'gettvinfo':
                    publish(s, mob + 'platform_service/data/gettvinfo', json.dumps(
                            {'fake_sleep': 1, 'fake_sleep_state': 1 if TV.on else 0}, separators=(', ', ' : ')))
                elif action == 'applist':
                    publish(s, mob + 'ui_service/data/applist', TV.apps)
                elif action == 'sourcelist':
                    publish(s, mob + 'ui_service/data/sourcelist', TV.sources)
                elif action == 'sendkey' and payload.startswith('KEY_POWER'):
                    if TV.lose_keys > 0:
                        TV.lose_keys -= 1
                    elif payload == 'KEY_POWER':
                        TV.on = not TV.on
                    elif TV.discrete:
                        TV.on = payload == 'KEY_POWERON'
    except (EOFError, OSError, ssl.SSLError):
        pass


def accept_loop(srv):
    while True:
        raw, _ = srv.accept()
        threading.Thread(target=serve, args=(raw,), daemon=True).start()


def got(timeout=2.0):
    try:
        return TV.published.get(timeout=timeout)
    except queue.Empty:
        return None


def drain():
    while not TV.published.empty():
        TV.published.get()


def expect(name, action, payload=None, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        g = got(end - time.time())
        if g is None:
            break
        if g[0] == action and (payload is None or g[1] == payload):
            check(name, True)
            return g
    check(name + ' (%s %s not seen)' % (action, payload), False)
    return None


def nothing(name, action, timeout=1.0):
    end = time.time() + timeout
    while time.time() < end:
        g = got(end - time.time())
        if g and g[0] == action:
            check(name + ' (%s sent: %s)' % (action, g[1]), False)
            return
    check(name, True)


def main():
    os.makedirs(WORK, exist_ok=True)
    # the "VIDAA app" client certificate the TV wants
    cert, key = make_cert(WORK, 'vidaa_client')
    cert_pem, key_pem = open(cert).read(), open(key).read()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((HOST, PORT))
    srv.listen(8)
    threading.Thread(target=accept_loop, args=(srv,), daemon=True).start()
    hub = http.server.ThreadingHTTPServer((HOST, 18089), HubHandler)
    threading.Thread(target=hub.serve_forever, daemon=True).start()

    hub_path = os.path.join(tempfile.mkdtemp(prefix='hub'), 'hub.sock')
    hub_sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    hub_sock.bind(hub_path)

    def hub_got(pred, timeout=4.0):
        """The next datagram to the Hub that fits, None when there is none in time"""
        end = time.time() + timeout
        while time.time() < end:
            hub_sock.settimeout(max(0.01, end - time.time()))
            try:
                d = json.loads(hub_sock.recv(8192))
            except socket.timeout:
                break
            if pred(d):
                return d
        return None

    def state_is(wait=6, **want):
        return hub_got(lambda d: 'states' in d and [s for s in d['states'] if s['device'] == '12' and
                                                  all(s[k] == v for k, v in want.items())], wait) is not None

    p = Plugin(BIN, WORK, 'hisense-vidaa', {'HARMONY_HUB_SOCKET': hub_path})
    cfg = {'host': HOST}
    try:
        print('[*] before pairing')
        p.send('DirectionUp', config=cfg, host=HOST)
        check('a command before pairing says so', wait_for(lambda: p.logged('is not paired yet')))

        print('[*] pairing without the client certificate')
        p.clear_status()
        p.send('pair', action='start_pair', host=HOST)
        st = p.status()
        check('no certificate: pairing fails with a hint', st and not st['ok'] and 'Certificate' in st['message'])

        print('[*] the device saved with the certificate (devices.json only): pairing reads it from there')
        other = {'id': '3', 'name': 'Xbox', 'type': 'IR', 'commands': [{'name': 'x{"plugin": "hisense-vidaa"}'}]}
        dev = {'id': '12', 'name': 'Lounge TV', 'plugin': 'hisense-vidaa',
               'config': {'host': HOST, 'mac': '', 'client_cert': cert_pem, 'client_key': key_pem}}
        with open(os.path.join(WORK, 'devices.json'), 'w') as f:
            f.write(json.dumps({'devices': [other, dev]}, indent='\t', separators=(',', ':\t')))
        p.clear_status()
        p.send('pair', action='start_pair', host=HOST)
        st = p.status()
        check('pairing with the certificate of devices.json: code asked', st and st['ok'] and st['stage'] == 'need_pin')
        check('certificate kept from devices.json', os.path.exists(os.path.join(p.data, 'client.crt')))
        os.unlink(os.path.join(p.data, 'client.crt'))
        os.unlink(os.path.join(p.data, 'client.key'))

        print('[*] the device saved with the certificate, pasted without line breaks')
        flat = dict(cfg, client_cert=cert_pem.replace('\n', ' '), client_key=key_pem.replace('\n', ''))
        p.send('Connect', config=flat)
        check('certificate kept', wait_for(lambda: os.path.exists(os.path.join(p.data, 'client.crt'))
                                          and os.path.exists(os.path.join(p.data, 'client.key'))))
        crt_mtime = os.path.getmtime(os.path.join(p.data, 'client.crt'))
        time.sleep(1.1)
        p.send('Connect', config=flat)
        time.sleep(0.5)
        check('the same certificate is not written again', os.path.getmtime(os.path.join(p.data, 'client.crt')) == crt_mtime)

        print('[*] pairing: wrong code, then the right one')
        p.clear_status()
        p.send('pair', action='start_pair', host=HOST)
        st = p.status()
        check('start: code asked', st and st['ok'] and st['stage'] == 'need_pin')
        check('the TV got vidaa_app_connect', expect('vidaa_app_connect sent', 'vidaa_app_connect') is not None)
        check('modern login accepted', TV.logins and TV.logins[-1][2] == 'login')
        p.clear_status()
        p.send('pair', action='finish_pair', pin='1111')
        st = p.status(8)
        check('wrong code refused', st and not st['ok'])
        p.clear_status()
        p.send('pair', action='start_pair', host=HOST)
        p.status()
        p.clear_status()
        p.send('pair', action='finish_pair', pin=str(CODE))
        st = p.status(10)
        check('right code: paired', st and st['ok'] and st['stage'] == 'done')
        sess = os.path.join(p.data, 'session-' + HOST)
        check('tokens kept', os.path.exists(sess) and 'access=AT' in open(sess).read())
        check('session file not readable by others', os.path.exists(sess) and (os.stat(sess).st_mode & 0o077) == 0)
        drain()

        print('[*] keys')
        p.send('DirectionUp', config=cfg)
        expect('DirectionUp -> KEY_UP', 'sendkey', 'KEY_UP')
        p.send('VolumeUp', 'press', config=cfg)
        p.send('VolumeUp', 'repeat', config=cfg)
        p.send('VolumeUp', 'release', config=cfg)
        expect('VolumeUp press', 'sendkey', 'KEY_VOLUMEUP')
        expect('VolumeUp repeat', 'sendkey', 'KEY_VOLUMEUP')
        p.send('Select', 'press', config=cfg)
        p.send('Select', 'repeat', config=cfg)
        expect('Select -> KEY_OK', 'sendkey', 'KEY_OK')
        nothing('Select does not repeat', 'sendkey')
        p.send('KEY_ZOOMIN', config=cfg)
        expect('a raw key name goes as written', 'sendkey', 'KEY_ZOOMIN')
        p.send('Guide', config=cfg)
        expect('Guide -> KEY_EPG', 'sendkey', 'KEY_EPG')
        p.send('Input', config=cfg)
        expect('Input -> KEY_INPUT', 'sendkey', 'KEY_INPUT')
        p.send('Channel List', config=cfg)
        expect('Channel List -> KEY_CHLIST', 'sendkey', 'KEY_CHLIST')
        p.send('Dash', config=cfg)
        expect('Dash -> KEY_CHANNELDOT', 'sendkey', 'KEY_CHANNELDOT')
        t0 = time.time()
        p.send('Audio Only On', config=cfg)
        expect('Audio Only On: wake key first', 'sendkey', 'KEY_INFO')
        expect('...then KEY_AUDIO', 'sendkey', 'KEY_AUDIO')
        check('...about 0.6 s after the wake key', time.time() - t0 >= 0.5)
        t1 = time.time()
        p.send('Screen On', config=cfg)
        expect('Screen On right after: the wake key...', 'sendkey', 'KEY_INFO')
        check('...held until the TV has blanked the screen (1.5 s)', time.time() - t1 >= 1.3)
        p.send('Audio Only', config=cfg)
        expect('Audio Only -> KEY_AUDIO', 'sendkey', 'KEY_AUDIO')
        t2 = time.time()
        p.send('Select', config=cfg)
        expect('a key right after KEY_AUDIO waits too', 'sendkey', 'KEY_OK')
        check('...for the TV (1.5 s)', time.time() - t2 >= 1.3)

        print('[*] power')
        TV.on = True
        p.send('PowerOn', config=cfg)
        nothing('PowerOn while on: no power key', 'sendkey')
        p.send('PowerOff', config=cfg)
        expect('PowerOff while on: the key that does not toggle', 'sendkey', 'KEY_POWEROFF')
        check('TV now in standby', wait_for(lambda: not TV.on))
        nothing('...and no second key once the TV is off', 'sendkey', timeout=2.0)
        p.send('PowerOff', config=cfg)
        nothing('PowerOff in standby: no power key', 'sendkey')
        p.send('PowerOn', config=cfg)
        expect('PowerOn in standby: the key that does not toggle', 'sendkey', 'KEY_POWERON')
        check('TV now on', wait_for(lambda: TV.on))
        nothing('...and no second key once the TV is on', 'sendkey', timeout=2.0)

        TV.lose_keys = 1
        p.send('PowerOff', config=cfg)
        expect('a lost PowerOff...', 'sendkey', 'KEY_POWEROFF')
        expect('...is sent again', 'sendkey', 'KEY_POWEROFF')
        check('TV off after the second key', wait_for(lambda: not TV.on))
        nothing('...with no toggle after it', 'sendkey', timeout=2.0)

        p.send('PowerOn', config=cfg)
        expect('PowerOn', 'sendkey', 'KEY_POWERON')
        wait_for(lambda: TV.on)
        TV.on = False  # HDMI-CEC switches it off right after
        expect('switched off again over HDMI-CEC: PowerOn once more', 'sendkey', 'KEY_POWERON')
        check('TV on in the end', wait_for(lambda: TV.on))
        nothing('...and left alone', 'sendkey', timeout=2.0)

        p.send('PowerOff', config=cfg)
        expect('PowerOff', 'sendkey', 'KEY_POWEROFF')
        wait_for(lambda: not TV.on)
        p.send('PowerToggle', config=cfg)
        expect('the user switches the TV on right after', 'sendkey', 'KEY_POWER')
        check('TV on', wait_for(lambda: TV.on))
        nothing('...and the check of the PowerOff leaves it on', 'sendkey', timeout=2.0)

        TV.discrete = False
        p.send('PowerOff', config=cfg)
        expect('a TV without KEY_POWEROFF...', 'sendkey', 'KEY_POWEROFF')
        expect('...gets it twice', 'sendkey', 'KEY_POWEROFF')
        expect('...then the power key', 'sendkey', 'KEY_POWER')
        check('TV off', wait_for(lambda: not TV.on))
        nothing('...once', 'sendkey', timeout=2.0)
        p.send('PowerOn', config=cfg)
        expect('from then on the power key at once', 'sendkey', 'KEY_POWER')
        check('TV on', wait_for(lambda: TV.on))
        nothing('...once', 'sendkey', timeout=2.0)

        TV.discrete, TV.lose_keys = True, 9
        p.send('PowerOff', config=cfg)
        check('a TV that stays on is reported', wait_for(lambda: p.logged('is still on\n'), 8))
        TV.lose_keys = 0
        nothing('...and not tried for ever', 'sendkey', timeout=0.1) if TV.published.empty() else drain()

        print('[*] power key while the TV is off the network: Wake-on-LAN')
        off = {'host': '127.0.0.2', 'mac': 'aa:bb:cc:dd:ee:ff'}
        p.send('PowerToggle', config=off, host='127.0.0.2')
        check('PowerToggle off the network sends Wake-on-LAN',
              wait_for(lambda: p.logged('127.0.0.2 is off the network: Wake-on-LAN sent')))

        print('[*] inputs, volume, apps, raw')
        p.send('HDMI 2', config=cfg)
        expect('HDMI 2', 'changesource', '{"sourceid":"HDMI2"}')
        p.send('Input:AVS', config=cfg)
        expect('Input:<id>', 'changesource', '{"sourceid":"AVS"}')
        p.send('Volume', value=25, config=cfg)
        expect('Volume 25', 'changevolume', '25')
        p.send('app:plex', config=cfg)
        expect('app from the TV list', 'launchapp', '{"appId":"7","name":"Plex","url":"plex"}')
        p.send('app:ABC iview', config=cfg)
        expect('app name with a space', 'launchapp', '{"appId":"12","name":"ABC iview","url":"https://iview"}')
        p.send('app:netflix', config=cfg)
        expect('known app not in the list', 'launchapp', '{"appId":"1","name":"Netflix","url":"netflix"}')
        p.send('mqtt:ui_service/capability', config=cfg)
        expect('mqtt:<service>/<action>', 'capability', '')

        print('[*] Refresh Apps: the inputs and apps as commands of the device, through the Hub API')
        p.send('Refresh Apps', config=cfg, device_id='12')
        check('Refresh Apps logged', wait_for(lambda: p.logged('3 inputs and 2 apps on device 12, 0 removed')))
        got_cmds = Hub.commands.get('12', {})
        check('input named as the TV shows it', got_cmds.get('Input: Onkyo AVR') == 'PLUGIN:hisense-vidaa:Input:HDMI3')
        check('input without a display name: its source name', got_cmds.get('Input: HDMI 4') == 'PLUGIN:hisense-vidaa:Input:HDMI4')
        check('app command', got_cmds.get('App: ABC iview') == 'PLUGIN:hisense-vidaa:app:ABC iview')
        check('an app named as an input: the input only', 'App: Onkyo AVR' not in got_cmds)
        TV.apps = [a for a in TV.apps if a['name'] != 'Plex'] + [{'appId': '30', 'name': 'Stan.', 'url': 'stan'}]
        p.send('Refresh Apps', config=cfg, device_id='12')
        check('second refresh: removed app deleted', wait_for(lambda: p.logged('3 inputs and 2 apps on device 12, 1 removed')))
        check('...gone from the device', 'App: Plex' not in Hub.commands['12'] and 'App: Stan.' in Hub.commands['12'])
        p.send('Refresh Apps', config=cfg)
        check('no device id: says so', wait_for(lambda: p.logged('no device id from the Hub')))
        drain()

        print('[*] the TV drops the connection: the next command reconnects')
        for c in list(TV.conns):
            try:
                c.shutdown(socket.SHUT_RDWR)
                c.close()
            except OSError:
                pass
        n_logins = len(TV.logins)
        time.sleep(0.5)
        p.send('Home', config=cfg)
        expect('Home after a reconnect', 'sendkey', 'KEY_HOME')
        check('reconnect used the access token', len(TV.logins) > n_logins and TV.logins[-1][2] == 'access')

        print('[*] keepalive')
        pings = TV.pings
        check('idle session pinged', wait_for(lambda: TV.pings > pings, timeout=6))

        print('[*] expired access token: refresh token, then new tokens')
        p.send('Disconnect', config=cfg)
        time.sleep(0.3)
        txt = open(sess).read()
        lines = [l for l in txt.splitlines() if not l.startswith('access_until=')]
        lines.append('access_until=%d' % (time.time() - 10))
        open(sess, 'w').write('\n'.join(lines) + '\n')
        before = TV.issued
        p.send('Back', config=cfg)
        expect('Back after the refresh', 'sendkey', 'KEY_RETURNS', timeout=6)
        check('connected with the refresh token', any(k == 'refresh' for _, _, k in TV.logins))
        check('new tokens issued and kept', wait_for(lambda: TV.issued > before and
                                                     'access=AT%d.' % TV.issued in open(sess).read()))
        p.send('Disconnect', config=cfg)
        time.sleep(0.3)
        p.send('Menu', config=cfg)
        expect('the new access token works', 'sendkey', 'KEY_MENU')
        check('...as an access login', TV.logins[-1][2] == 'access')

        print('[*] replies and device state: a lost pairing reaches the Hub')
        p.send('Home', config=cfg, id='r1')
        d = hub_got(lambda d: d.get('id') == 'r1')
        check('a command the TV took: ok', d and d['ok'] is True)
        check('no state without stateSource plugin', hub_got(lambda d: 'states' in d, 1.5) is None)
        dev['stateSource'] = 'plugin'
        dev['config']['host'] = HOST
        devs = os.path.join(WORK, 'devices.json')
        with open(devs, 'w') as f:
            f.write(json.dumps({'devices': [other, dev]}, indent='\t', separators=(',', ':\t')))
        TV.on = True
        check('TV on', state_is(available=True, power='on'))
        TV.on = False
        with open(p.log_path) as f:
            n_sleep = f.read().count('announced standby')
        for c in list(TV.conns):
            try:
                publish(c, '/remoteapp/mobile/broadcast/platform_service/actions/tvsleep', '')
            except OSError:
                pass
        check('the TV announces standby', wait_for(lambda: open(p.log_path).read().count('announced standby') > n_sleep))
        check('TV in standby: off within seconds, still available', state_is(available=True, power='off'))
        good = TV.tokens
        TV.tokens = {'access': 'other', 'refresh': 'other'}
        for c in list(TV.conns):
            try:
                c.shutdown(socket.SHUT_RDWR)
                c.close()
            except OSError:
                pass
        check('the TV refuses the login: not available, no command needed', state_is(available=False, power='unknown'))
        check('...logged', p.logged('PAIRING LOST: ' + HOST))
        for n, c in enumerate(('PowerOn', 'PowerOff', 'HDMI 2', 'Home')):
            p.send(c, config=cfg, id='bad%d' % n)
            d = hub_got(lambda d: d.get('id') == 'bad%d' % n)
            check('%s: refused, with the reason' % c, d and d['ok'] is False and 'pairing lost' in d['reason'])
        p.log.flush()
        check('...logged once only', open(p.log_path).read().count('PAIRING LOST') == 1)
        check('still reported', state_is(20, available=False))
        p.clear_status()
        p.send('pair', action='start_pair', host=HOST)
        st = p.status()
        time.sleep(2.5)  # polls are due meanwhile: they leave the pairing alone
        p.clear_status()
        p.send('pair', action='finish_pair', pin=str(CODE))
        st = p.status(10)
        check('paired again while reporting', st and st['ok'] and st['stage'] == 'done')
        check('available again', state_is(available=True, power='off'))
        p.send('PowerOn', config=cfg, id='on')
        d = hub_got(lambda d: d.get('id') == 'on')
        check('PowerOn: ok', d and d['ok'] is True)
        check('on soon after', state_is(available=True, power='on'))
        dev['config']['host'] = '127.0.0.2'
        with open(devs, 'w') as f:
            f.write(json.dumps({'devices': [dev]}))
        open(os.path.join(p.data, 'session-127.0.0.2'), 'w').write(open(sess).read())
        check('a paired TV off the network: off, not a lost pairing', state_is(available=True, power='off'))
        off = dict(cfg, host='127.0.0.2', mac='aa:bb:cc:dd:ee:ff')
        p.send('PowerOff', config=off, host='127.0.0.2', id='offnet')
        d = hub_got(lambda d: d.get('id') == 'offnet')
        check('PowerOff of it: ok', d and d['ok'] is True)
        p.send('HDMI 2', config=off, host='127.0.0.2', id='offhdmi')
        d = hub_got(lambda d: d.get('id') == 'offhdmi')
        check('an input of it: does not answer', d and d['ok'] is False and 'does not answer' in d['reason'])

        bad = [g for g in list(TV.published.queue) if g[0] == 'bad-topic']
        check('every publish on a topic the TV listens on', not bad and not TV.bad_topics)
        p.clear_status()
        p.send('Diag', config=cfg)
        st = p.status()
        check('Diag: recent log in the status file', st and st.get('stage') == 'diag' and 'connected to' in st['message'])
        check('Diag: no token in it', st and 'AT' + str(TV.issued) + '.' not in st['message'])
        check('no secret in the log', not p.logged(TV.tokens['access']) and not p.logged('PRIVATE KEY'))
    finally:
        rc = p.stop()
        check('stops cleanly on SIGTERM', rc == 0)
    if failures:
        print('[-] %d failure(s)' % len(failures))
        sys.exit(1)
    print('[+] hisense-vidaa fake TV tests passed')


main()

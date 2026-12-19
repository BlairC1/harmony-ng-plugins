#!/usr/bin/env python3
"""onkyo-avr against a fake receiver (eISCP on 127.0.0.1:18128, given as the device's port).
Usage: test_fake_onkyo.py <bin> <work>"""
import os, queue, socket, struct, sys, threading, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'scripts'))
from fake_ws import Plugin, check, failures, wait_for  # noqa: E402

BIN, WORK = sys.argv[1], sys.argv[2]
PORT = 18128


class AVR:
    got = queue.Queue()
    conns = 0
    bad = []
    drop = False  # close each connection after its first command

    @staticmethod
    def get(timeout=2.0):
        try:
            return AVR.got.get(timeout=timeout)
        except queue.Empty:
            return None


def serve(c):
    AVR.conns += 1
    buf = b''
    while True:
        try:
            d = c.recv(4096)
        except OSError:
            return
        if not d:
            return
        buf += d
        while len(buf) >= 16:
            if buf[:4] != b'ISCP' or struct.unpack('>I', buf[4:8])[0] != 16 or buf[12] != 1:
                AVR.bad.append(buf[:16])
                return
            n = struct.unpack('>I', buf[8:12])[0]
            if len(buf) < 16 + n:
                break
            data, buf = buf[16:16 + n], buf[16 + n:]
            if not (data.startswith(b'!1') and data.endswith(b'\r')):
                AVR.bad.append(data)
                return
            cmd = data[2:-1].decode()
            AVR.got.put(cmd)
            # the receiver answers each command with its state (the plugin reads and drops it)
            ans = b'!1' + cmd[:3].encode() + b'01\x1a\r\n'
            c.sendall(b'ISCP' + struct.pack('>II', 16, len(ans)) + b'\x01\x00\x00\x00' + ans)
            if AVR.drop:
                c.close()
                return


def accept_loop(srv):
    while True:
        c, _ = srv.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()


srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(('127.0.0.1', PORT))
srv.listen(4)
threading.Thread(target=accept_loop, args=(srv,), daemon=True).start()

p = Plugin(BIN, WORK, 'onkyo-avr')
cfg = {'host': '127.0.0.1', 'port': PORT}

try:
    for name, iscp in (('PowerOn', 'PWR01'), ('VolumeUp', 'MVLUP'), ('InputGame', 'SLI02'),
                       ('ModeMovie/Tv', 'LMDMOVIE'), ('MuteToggle', 'AMTTG'), ('DiracSlot2', 'DSSC02'),
                       ('PlayPause', 'NTCP/P'), ('iscp:SLI2B', 'SLI2B')):
        p.send(name, config=cfg)
        check('%s -> %s' % (name, iscp), AVR.get() == iscp)
    check('one connection for all of them', AVR.conns == 1)
    check('every packet well formed', not AVR.bad)

    for a in ('press', 'repeat', 'repeat', 'repeat', 'release'):
        p.send('VolumeDown', a, config=cfg)
    check('held VolumeDown -> sent on press and each repeat',
          [AVR.get() for _ in range(4)] == ['MVLDOWN'] * 4 and AVR.get(0.4) is None)
    for a in ('press', 'repeat', 'repeat', 'release'):
        p.send('DirectionUp', a, config=cfg)
    check('held arrow repeats', [AVR.get() for _ in range(3)] == ['OSDUP'] * 3 and AVR.get(0.4) is None)
    for a in ('press', 'repeat', 'repeat', 'release'):
        p.send('ModeNext', a, config=cfg)
    check('held ModeNext -> once (it cycles)', AVR.get() == 'LMDUP' and AVR.get(0.4) is None)
    for a in ('press', 'repeat', 'release'):
        p.send('PowerOff', a, config=cfg)
    check('held PowerOff -> once', AVR.get() == 'PWR00' and AVR.get(0.4) is None)

    p.send('Volume', value=0x2A, config=cfg)
    check('Volume 42 -> MVL2A', AVR.get() == 'MVL2A')
    p.send('NoSuchKey', config=cfg)
    check('unknown command: logged, nothing sent', wait_for(lambda: p.logged('unknown command NoSuchKey'))
          and AVR.get(0.4) is None)

    kept = AVR.conns
    time.sleep(2.5)
    p.send('VolumeDown', config=cfg)
    check('the connection is kept between bursts of keys (no new one after a pause)',
          AVR.get() == 'MVLDOWN' and AVR.conns == kept)

    AVR.drop = True
    before = AVR.conns
    p.send('VolumeUp', config=cfg)
    check('first after a drop -> sent', AVR.get() == 'MVLUP')
    time.sleep(0.3)
    p.send('VolumeUp', config=cfg)
    check('the receiver closed the link: a new one carries the next command', AVR.get() == 'MVLUP' and AVR.conns > before)
    AVR.drop = False

    p.send('VolumeUp', config=dict(cfg, port=PORT + 1))
    check('nothing listening: logged', wait_for(lambda: p.logged('no connection to 127.0.0.1:%d' % (PORT + 1))))

    p.clear_status()
    p.send('', 'start_pair', config=cfg)
    st = p.status()
    check('pairing button finds the receiver', st is not None and st.get('ok') is True)
finally:
    rc = p.stop()
check('stops on SIGTERM', rc == 0)
print('onkyo-avr fake receiver: %s' % ('all passed' if not failures else '%d FAILED' % len(failures)))
sys.exit(1 if failures else 0)

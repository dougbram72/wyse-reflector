#!/usr/bin/env python3
"""Drive a real device through its web page and its reflectors.

  e2e.py setup HOST[:PORT] BACKUP_FILE    new device: wizard, all three reflectors, traffic, save a backup
  e2e.py restore HOST[:PORT] BACKUP_FILE  another new device: restore that backup
"""
import http.client
import json
import re
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'payload'))
import reflectorconf as conf  # noqa: E402

PASSWORD, PHRASE = 'e2e settings password', 'e2e backup password'
FORM = {'callsign': 'N0CALL', 'title': 'E2E Reflector', 'ysf_enabled': 'on', 'ysf_name': 'US-E2E Room', 'ysf_id': '12345', 'ysf_port': '42000',
        'p25_enabled': 'on', 'p25_name': 'E2E P25', 'p25_tg': '12345', 'p25_port': '41000',
        'nxdn_enabled': 'on', 'nxdn_name': 'E2E NXDN', 'nxdn_tg': '12346', 'nxdn_port': '41400'}


def say(text):
    print('ok  ', text, flush=True)


class Device:
    def __init__(self, address):
        self.host, _, port = address.partition(':')
        self.port, self.cookie, self.page = int(port or 8080), '', ''

    def ask(self, method, path, form=None):
        link = http.client.HTTPConnection(self.host, self.port, timeout=60)
        link.request(method, path, urlencode(form) if form is not None else None,
                     {'Cookie': self.cookie, 'Content-Type': 'application/x-www-form-urlencoded'})
        reply = link.getresponse()
        self.status, self.place, self.page = reply.status, reply.getheader('Location', ''), reply.read().decode()
        if reply.getheader('Set-Cookie'):
            self.cookie = reply.getheader('Set-Cookie').split(';')[0]
        link.close()
        return self.page

    def get(self, path):
        return self.ask('GET', path)

    def post(self, path, form):
        found = re.search(r'name="csrf" value="([^"]+)"', self.page)
        return self.ask('POST', path, {**({'csrf': found[1]} if found else {}), **form})

    def finish(self):
        found = re.search(r'data-id="([0-9a-f]+)"', self.page)
        assert found, (self.status, self.place, re.findall('class="(?:banner )?error">[^<]*', self.page))
        for _ in range(120):
            answer = self.get('/result?id=' + found[1])
            if self.status == 200 and not json.loads(answer).get('running'):
                answer = json.loads(answer)
                assert answer['ok'], answer
                return answer['message']
            time.sleep(1)
        raise AssertionError('no answer from wyse-reflector-apply')

    def wait(self, seconds):
        end = time.time() + seconds
        while True:
            try:
                if self.get('/healthz') == 'ok':
                    return
            except (OSError, http.client.HTTPException):
                pass
            assert time.time() < end, 'the web page never answered'
            time.sleep(2)

    def choose_password(self):
        self.get('/setup')
        self.post('/setup/password', {'password': PASSWORD, 'repeat': PASSWORD})
        assert self.status == 303 and self.place == '/setup', (self.status, self.place, self.page[-500:])
        self.get('/setup')

    def answering(self):
        for mode in conf.MODES:
            assert conf.probe(FORM, mode, self.host), f'{mode} does not answer'
            say(f'{conf.LABELS[mode]} answers the DVRef checker’s request')

    def until(self, what, test, seconds=30):
        end = time.time() + seconds
        while not test():
            assert time.time() < end, f'{what}: {self.page[-1500:]}'
            time.sleep(1)
        say(what)


def traffic(device):
    """A made-up hotspot links to each reflector and talks on YSF."""
    call = b'N0CALL    '
    socks = {}
    for mode, hello in (('p25', b'\xf0' + call), ('ysf', b'YSFP' + call), ('nxdn', b'NXDNP' + call + (12346).to_bytes(2, 'big'))):
        socks[mode] = sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(5)
        sock.connect((device.host, int(FORM[f'{mode}_port'])))
        sock.send(hello)
        assert sock.recv(256), mode

    def linked():
        feed = json.loads(device.get('/nodes.json')) if device.get('/nodes.json') and device.status == 200 else {'reflectors': []}
        return len(feed['reflectors']) == 3 and all([n['callsign'] for n in r['nodes']] == ['N0CALL'] and r['running'] for r in feed['reflectors'])
    device.until('a linked hotspot shows on all three reflectors', linked)

    def frame(count, last):
        return (b'YSFD' + call + b'AB1CDE    ' + b'ALL       ' + bytes([count * 2 + last])).ljust(155, b'\0')
    for n in range(10):
        socks['ysf'].send(frame(n, 0))
        time.sleep(0.1)
    socks['ysf'].send(frame(10, 1))
    device.until('the call is in Recent Activity', lambda: re.search(r'<th scope="row">AB1CDE</th>.*?YSF.*?N0CALL', device.get('/status')))
    return socks


def setup(device, backup):
    device.choose_password()
    say('password set')
    device.get('/setup?step=reflectors')
    device.post('/setup?step=reflectors', FORM)
    device.get(device.place)
    device.post('/setup?step=internet', {'access': 'local'})
    device.get(device.place)
    device.post('/setup?step=review', {})
    say('wizard: ' + device.finish())
    device.answering()
    traffic(device)
    page = device.get('/maintain')
    device.post('/backup', {'passphrase': PHRASE, 'repeat': PHRASE})
    assert json.loads(device.page)['encrypted'] is True
    Path(backup).write_text(device.page)
    say('backup saved')
    device.page = page
    device.post('/update', {'action': 'check'})
    assert device.status == 303
    say('update check runs')


def restore(device, backup):
    device.choose_password()
    device.post('/restore', {'file': Path(backup).read_text(), 'passphrase': PHRASE})
    say('restore: ' + device.finish())
    device.answering()
    assert 'E2E Reflector' in device.get('/')
    say('the new device took over')


if __name__ == '__main__':
    target = Device(sys.argv[2])
    target.wait(300)
    {'setup': setup, 'restore': restore}[sys.argv[1]](target, sys.argv[3])

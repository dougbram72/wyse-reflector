"""Tests that need no Linux and no root: python -m unittest discover -s tests"""
import base64
import hashlib
import http.client
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import threading
import time
import unittest
from pathlib import Path
from urllib.parse import urlencode

TEMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
BASE = Path(TEMP.name)
os.environ.update(WYSE_REFLECTOR_ROOT=str(BASE / 'root'), WYSE_REFLECTOR_RUN=str(BASE / 'run'),
                  WYSE_REFLECTOR_STATUS=str(BASE / 'status.json'), WYSE_REFLECTOR_HISTORY=str(BASE / 'calls.json'))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'payload'))
import collector  # noqa: E402
import dashboard  # noqa: E402
import reflectorconf as conf  # noqa: E402
import reflectorupdate  # noqa: E402

FORM = {'callsign': 'n0call', 'title': 'Test Reflector', 'ysf_enabled': 'on', 'ysf_name': 'US-Test Room', 'ysf_port': '42000',
        'p25_enabled': 'on', 'p25_name': 'Test P25', 'p25_tg': '12345', 'p25_port': '41000', 'access': 'local'}
KEY = base64.b64encode(bytes(range(32))).decode()
KEY2 = base64.b64encode(bytes(range(1, 33))).decode()
WG = f"""[Interface]
PrivateKey = {KEY}
Address = fe80::1/64, 44.128.0.10/24
DNS = 44.128.0.1
MTU = 1380

[Peer]
PublicKey = {KEY2}
Endpoint = 192.0.2.1:44008
PersistentKeepalive = 20
AllowedIPs = 0.0.0.0/0, ::/0
"""


class Result:
    def __init__(self, code=0, out='', err=''):
        self.returncode, self.stdout, self.stderr = code, out, err


class FakeSystem:
    """Stands in for systemctl and nft, remembering which units run."""

    def __init__(self, fail=None):
        self.calls, self.active, self.fail = [], set(), fail
        self.rules, self.substate = set(), ''
        self.files, self.stuck = [], False    # whether the tunnel's file was there at each call; a tunnel that will not stop

    def __call__(self, args, **_):
        self.calls.append(args)
        self.files.append(conf.WIREGUARD.exists())
        if args[0] == 'ip' and args[2:4] == ['rule', 'show']:
            return Result(0, '\n'.join(['0:\tfrom all lookup local'] + ([f'32765:\tnot from all fwmark 0xac0c lookup {conf.TUNNEL_TABLE}'] if args[1] in self.rules else [])))
        if args[0] == 'ip' and args[2:4] == ['rule', 'delete'] and args[-1] == str(conf.TUNNEL_TABLE) and not self.stuck:
            self.rules.discard(args[1])
        if args[:2] == ['systemctl', 'show']:
            return Result(0, self.substate)
        if args[0] == 'journalctl':
            return Result(0, '[#] ip link add\nRTNETLINK answers: Permission denied\n')
        if args[:3] == ['ip', 'link', 'show']:
            return Result(0 if self.stuck or conf.TUNNEL_UNIT in self.active else 1)
        if self.fail and self.fail(args):
            return Result(1, '', 'made to fail')
        if args[0] == 'systemctl':
            names = [a for a in args[2:] if not a.startswith('--')]
            if args[1] == 'is-active':
                return Result(0 if names[0] in self.active else 3, 'active' if names[0] in self.active else 'inactive')
            if args[1] in ('restart', 'start'):
                self.active.update(names)
            if args[1] in ('disable', 'stop'):
                self.active.difference_update(names)
        return Result()

    def restarted(self):
        return [a[2] for a in self.calls if a[:2] == ['systemctl', 'restart']]


def answers(*_args, **_kwargs):
    return True


def clean_root():
    for path in (conf.SETTINGS, conf.TUNNEL, conf.FIREWALL, conf.BLOCKLIST, conf.WIREGUARD, *conf.INI.values()):
        path.unlink(missing_ok=True)


class Settings(unittest.TestCase):
    def test_good(self):
        values, errors = conf.validate(FORM)
        self.assertEqual(errors, {})
        self.assertEqual(values['callsign'], 'N0CALL')
        self.assertEqual(conf.enabled(values), ['p25', 'ysf'])

    def test_bad(self):
        for change, field in (({'callsign': 'nope!'}, 'callsign'), ({'callsign': '12345'}, 'callsign'), ({'p25_tg': '9999'}, 'p25_tg'), ({'p25_tg': '7'}, 'p25_tg'),
                              ({'p25_tg': '70000'}, 'p25_tg'), ({'ysf_id': '123'}, 'ysf_id'), ({'ysf_name': 'x' * 17}, 'ysf_name'),
                              ({'ysf_name': 'a\nPort=1'}, 'ysf_name'), ({'ysf_name': 'a#b'}, 'ysf_name'), ({'p25_port': '42000'}, 'ysf_port'),
                              ({'p25_port': '8080'}, 'p25_port'), ({'p25_port': '80'}, 'p25_port'), ({'access': 'forward'}, 'public_host'),
                              ({'access': 'forward', 'public_host': 'http://x.example'}, 'public_host'), ({'access': '44net'}, 'tunnel_text'),
                              ({'access': 'other'}, 'access'), ({'ysf_enabled': '', 'p25_enabled': ''}, 'modes'),
                              ({'blocklist': 'N0CALL\nbad{line'}, 'blocklist')):
            with self.subTest(change=change):
                self.assertIn(field, conf.validate({**FORM, **change})[1])

    def test_mode_that_is_off_never_blocks(self):
        values, errors = conf.validate({**FORM, 'nxdn_name': '#' * 40, 'nxdn_tg': 'x', 'nxdn_port': '1'})
        self.assertEqual(errors, {})
        self.assertEqual((values['nxdn_name'], values['nxdn_tg'], values['nxdn_port']), ('', '', '41400'))

    def test_names(self):
        off = dict.fromkeys(('p25_enabled', 'ysf_enabled', 'nxdn_enabled'), False)
        self.assertEqual(conf.names({**off, 'ysf_enabled': True}), 'YSF')
        self.assertEqual(conf.names({**off, 'p25_enabled': True, 'ysf_enabled': True}), 'P25 and YSF')
        self.assertEqual(conf.names(dict.fromkeys(off, True)), 'P25, YSF and NXDN')

    def test_ini(self):
        values, _ = conf.validate({**FORM, 'nxdn_enabled': 'on', 'nxdn_name': 'Test', 'nxdn_tg': '12345', 'nxdn_port': '41400', 'ysf_id': '12345'})
        self.assertIn('TG=12345\nDaemon=0', conf.render_ini(values, 'nxdn'))
        self.assertIn('Id=12345\nName=US-Test Room\nDescription=N0CALL', conf.render_ini(values, 'ysf'))
        self.assertIn('Port=41000', conf.render_ini(values, 'p25'))
        self.assertIn('File=/etc/wyse-reflector/blocklist.txt', conf.render_ini(values, 'p25'))


class Tunnel(unittest.TestCase):
    def test_commands_are_dropped(self):
        evil = WG.replace('[Peer]', 'PostUp = touch /tmp/owned\nPreUp=rm -rf /\nTable = off\nSaveConfig = true\n[Peer]')
        made = conf.render_tunnel(conf.parse_tunnel(evil))
        for word in ('owned', 'rm -rf', 'Table', 'SaveConfig', 'DNS', 'PostUp'):
            self.assertNotIn(word, made)
        self.assertIn('PreUp = /usr/sbin/nft -f /etc/wyse-reflector/44net.nft', made)

    def test_ipv6_only_when_the_tunnel_has_it(self):
        self.assertEqual(conf.parse_tunnel(WG)['allowed'], ['0.0.0.0/0'])
        self.assertEqual(conf.parse_tunnel(WG)['addresses'], ['44.128.0.10/24'])
        self.assertIn('::/0', conf.parse_tunnel(WG.replace('fe80::1/64', '2001:db8::5/64'))['allowed'])

    def test_bad(self):
        for old, new in ((KEY, 'short'), ('44.128.0.10/24', '10.0.0.5/24'), ('0.0.0.0/0', '44.0.0.0/9'), ('192.0.2.1:44008', 'nowhere'),
                         ('192.0.2.1:44008', '192.0.2.1:99999'), ('192.0.2.1:44008', 'a;reboot.example:1'), ('44.128.0.10/24', 'x'), ('[Peer]', '[Other]'), (WG, 'hello'),
                         ('MTU = 1380', 'MTU = 9')):
            with self.subTest(new=new), self.assertRaises(conf.ConfigError):
                conf.parse_tunnel(WG.replace(old, new))

    def test_windows_file(self):
        self.assertEqual(conf.parse_tunnel('\ufeff' + WG.replace('\n', '\r\n')), conf.parse_tunnel(WG))

    def test_firewall(self):
        values, _ = conf.validate({**FORM, 'access': '44net'}, True)
        rules = conf.render_firewall(values)
        self.assertIn('udp dport { 41000, 42000 } accept', rules)
        self.assertNotIn('8080', rules)
        self.assertNotIn('8081', rules)
        self.assertIn('tcp dport 8081 accept', conf.render_firewall({**values, 'public_page': True}))


class Apply(unittest.TestCase):
    def setUp(self):
        clean_root()
        self.system = FakeSystem()

    def test_only_changed_reflectors_restart(self):
        values, _ = conf.validate(FORM)
        conf.apply(values, None, self.system, answers)
        self.assertEqual(sorted(self.system.restarted()), ['wyse-p25reflector.service', 'wyse-ysfreflector.service'])
        self.system.calls.clear()
        conf.apply(values, None, self.system, answers)
        self.assertEqual(self.system.restarted(), [])
        values, _ = conf.validate({**FORM, 'ysf_name': 'Another', 'blocklist': 'N0CALL'})
        conf.apply(values, None, self.system, answers)
        self.assertEqual(self.system.restarted(), ['wyse-ysfreflector.service'])
        self.assertEqual(conf.BLOCKLIST.read_text(), 'N0CALL\n')

    def test_turning_off_removes(self):
        conf.apply(conf.validate(FORM)[0], None, self.system, answers)
        conf.apply(conf.validate({**FORM, 'p25_enabled': ''})[0], None, self.system, answers)
        self.assertFalse(conf.INI['p25'].exists())
        self.assertNotIn('wyse-p25reflector.service', self.system.active)

    def test_failure_puts_everything_back(self):
        conf.apply(conf.validate(FORM)[0], None, self.system, answers)
        before = {p: p.read_bytes() for p in (conf.SETTINGS, *conf.INI.values()) if p.exists()}
        values, _ = conf.validate({**FORM, 'ysf_name': 'Changed', 'access': '44net'}, True)
        for fail, probing in ((lambda a: a[0] == 'nft' and a[1] == '-f', answers), (lambda a: a[1] == 'start' and 'wg-quick' in a[-1], answers),
                              (None, lambda *a, **k: False)):
            self.system.fail = fail
            with self.assertRaises(conf.ConfigError):
                conf.apply(values, conf.parse_tunnel(WG), self.system, probing)
            self.assertEqual({p: p.read_bytes() for p in before}, before)
            self.assertFalse(conf.WIREGUARD.exists() or conf.TUNNEL.exists())
            self.assertNotIn(conf.TUNNEL_UNIT, self.system.active)
            self.assertIn('wyse-ysfreflector.service', self.system.active)

    def test_firewall_loads_before_tunnel(self):
        conf.apply(conf.validate({**FORM, 'access': '44net'}, True)[0], conf.parse_tunnel(WG), self.system, answers)
        kinds = [a for a in self.system.calls if a[0] == 'nft' or (a[1] == 'start' and 'wg-quick' in a[-1])]
        kinds = [k for k in kinds if k[1] != 'list']
        self.assertEqual([k[0] for k in kinds[:2]], ['nft', 'systemctl'])
        self.assertEqual(conf.load()['tunnel_address'], '44.128.0.10')
        # A change of ports reloads the firewall but leaves the tunnel up.
        self.system.calls.clear()
        conf.apply(conf.validate({**FORM, 'access': '44net', 'p25_port': '41001'}, True)[0], conf.load_tunnel(), self.system, answers)
        self.assertIn('nft', [a[0] for a in self.system.calls])
        self.assertEqual(self.system.restarted(), ['wyse-p25reflector.service'])


class LeavingTunnel(unittest.TestCase):
    def setUp(self):
        clean_root()
        self.system = FakeSystem()
        conf.apply(conf.validate({**FORM, 'access': '44net'}, True)[0], conf.parse_tunnel(WG), self.system, answers)
        self.system.calls.clear()
        self.system.files.clear()

    def test_stops_before_its_files_go(self):
        conf.apply(conf.validate(FORM)[0], conf.load_tunnel(), self.system, answers)
        stop = self.system.calls.index(['systemctl', 'stop', conf.TUNNEL_UNIT])
        self.assertTrue(self.system.files[stop])
        self.assertLess(stop, self.system.calls.index(['nft', 'delete', 'table', 'inet', 'wyse_reflector']))
        self.assertNotIn(conf.TUNNEL_UNIT, self.system.active)

    def test_firewall_stays_if_it_will_not_stop(self):
        self.system.stuck = True
        with self.assertRaisesRegex(conf.ConfigError, 'could not be stopped'):
            conf.apply(conf.validate(FORM)[0], conf.load_tunnel(), self.system, answers)
        self.assertNotIn(['nft', 'delete', 'table', 'inet', 'wyse_reflector'], self.system.calls)
        self.assertTrue(conf.WIREGUARD.exists() and conf.FIREWALL.exists())
        self.assertEqual(conf.load()['access'], '44net')

    def test_left_over_routing_rules_go(self):
        self.system.rules = {'-4', '-6'}
        conf.apply(conf.validate(FORM)[0], conf.load_tunnel(), self.system, answers)
        self.assertEqual(self.system.rules, set())

    def test_left_over_rules_that_stay_are_an_error(self):
        self.system.rules, self.system.stuck = {'-4'}, True
        with self.assertRaisesRegex(conf.ConfigError, 'could not be stopped'):
            conf._stop_tunnel(self.system)

    def test_a_tunnel_that_fails_says_why(self):
        real, self.system.substate = conf._active, 'auto-restart'
        self.addCleanup(setattr, conf, '_active', real)
        conf._active = lambda run, unit: unit != conf.TUNNEL_UNIT and real(run, unit)
        with self.assertRaisesRegex(conf.ConfigError, 'did not start: RTNETLINK answers: Permission denied'):
            conf._start_tunnel(self.system)


class Backup(unittest.TestCase):
    def setUp(self):
        clean_root()
        self.system = FakeSystem()
        values, _ = conf.validate({**FORM, 'access': '44net', 'blocklist': 'N0CALL # test', 'public_page': 'on', 'ysf_id': '12345'}, True)
        self.settings = conf.apply(values, conf.parse_tunnel(WG), self.system, answers)

    def test_round_trip(self):
        for phrase in ('', 'a long password'):
            text = conf.make_backup(phrase)
            self.assertEqual(KEY in text, not phrase)
            clean_root()
            self.assertEqual(conf.restore_backup(text, phrase, self.system, answers), self.settings)
            self.assertEqual(conf.load_tunnel(), conf.parse_tunnel(WG))
            self.assertIn(KEY, conf.WIREGUARD.read_text())

    def test_wrong_password_and_damage(self):
        text = conf.make_backup('a long password')
        data = json.loads(text)
        flipped = base64.b64encode(bytes([base64.b64decode(data['data'])[0] ^ 1]) + base64.b64decode(data['data'])[1:]).decode()
        for bad, phrase in ((text, ''), (text, 'wrong'), (json.dumps({**data, 'data': flipped}), 'a long password'), (json.dumps({**data, 'nonce': ''}), 'a long password'),
                            (json.dumps({**data, 'salt': 5}), 'a long password'), ('{}', ''), ('[]', ''), ('null', ''), ('x', ''), ('[' * 100000, ''),
                            (json.dumps({**data, 'version': 99}), 'a long password'), (json.dumps({**data, 'encrypted': False}), '')):
            with self.subTest(bad=bad[:40]), self.assertRaises(conf.ConfigError):
                conf.read_backup(bad, phrase)

    def test_edited_backup_is_checked(self):
        data = json.loads(conf.make_backup())
        for part, change in (('settings', {'ysf_name': 'a\nb'}), ('settings', {'p25_port': 8080}), ('tunnel', {'endpoint': 'x\nPostUp = reboot'}),
                             ('tunnel', {'addresses': ['44.128.0.10/24\nPostUp = reboot']}), ('tunnel', {'addresses': 5}), ('tunnel', {'private_key': [1]})):
            edited = json.loads(json.dumps(data))
            edited['data'][part].update(change)
            with self.subTest(change=change), self.assertRaises(conf.ConfigError):
                conf.read_backup(json.dumps(edited))


class Collector(unittest.TestCase):
    def feed(self, tracker, mode, *lines, start=1000.0):
        for n, text in enumerate(lines):
            tracker.line(mode, start + n, 'M: 2026-01-01 00:00:00.000 ' + text)

    def snapshot(self, tracker):
        return tracker.snapshot({m: 'active' for m in conf.MODES}, 2000.0)

    def test_links_and_calls(self):
        t = collector.Tracker()
        self.feed(t, 'p25', 'Starting P25Reflector-20261012', 'Adding N0CALL     (192.0.2.5:41000)', 'Adding RFCKRD0    (198.51.100.1:5000)',
                  'Removing RFCKRD0    (198.51.100.1:5000) unlinked', 'Transmission started from N0CALL    ', 'Transmission from 1234567 at N0CALL     to TG 12345')
        snap = self.snapshot(t)['modes']['p25']
        self.assertEqual([(n['callsign'], n['address']) for n in snap['linked']], [('N0CALL', '192.0.2.5:41000')])
        self.assertEqual(snap['refcheck'], 1002.0)
        self.assertEqual((snap['active']['station'], snap['active']['node'], snap['active']['target']), ('1234567', 'N0CALL', 'TG 12345'))
        self.feed(t, 'p25', 'Received end of transmission', 'Removing N0CALL     (192.0.2.5:41000) disappeared', start=1010.0)
        snap = self.snapshot(t)
        self.assertEqual((snap['modes']['p25']['linked'], snap['modes']['p25']['active']), ([], None))
        self.assertEqual((snap['calls'][0]['seconds'], snap['calls'][0]['result']), (5.0, 'end'))

    def test_ysf(self):
        t = collector.Tracker()
        self.feed(t, 'ysf', 'Currently linked repeaters/gateways:', '    N0CALL    : 192.0.2.5:42000 3/60', '    AB1CDE-RPT: 2001:db8::1:42000 3/60',
                  'Received data from ?????????? to ALL        at N0CALL-ND', 'Received data from N0CALL     to ALL        at N0CALL-ND', 'Network watchdog has expired')
        snap = self.snapshot(t)
        self.assertEqual([n['callsign'] for n in snap['modes']['ysf']['linked']], ['AB1CDE-RPT', 'N0CALL'])
        self.assertEqual((snap['calls'][0]['station'], snap['calls'][0]['node'], snap['calls'][0]['result']), ('N0CALL', 'N0CALL-ND', 'lost'))
        self.assertEqual((len(snap['calls']), snap['calls'][0]['started']), (1, 1003.0))
        self.feed(t, 'ysf', 'No repeaters/gateways linked')
        self.assertEqual(self.snapshot(t)['modes']['ysf']['linked'], [])

    def test_replay_keeps_calls_once(self):
        lines = ('Transmission from 1 at N0CALL     to TG 5', 'Received end of transmission')
        first = collector.Tracker()
        self.feed(first, 'nxdn', *lines)
        again = collector.Tracker(first.calls)
        self.feed(again, 'nxdn', *lines)
        self.assertEqual(len(again.calls), 1)

    def test_running(self):
        collector.SERVICES = BASE / 'cgroup'
        (collector.SERVICES / conf.UNITS['p25']).mkdir(parents=True)
        (collector.SERVICES / conf.UNITS['p25'] / 'cgroup.events').write_text('populated 1\nfrozen 0\n')
        self.assertEqual(collector.unit_states(), {'p25': 'active', 'ysf': 'inactive', 'nxdn': 'inactive'})

    def test_bytes_message(self):
        self.assertEqual(collector.journal_message({'MESSAGE': [65, 255, 66]}), 'A\ufffdB')


class Update(unittest.TestCase):
    def setUp(self):
        self.real = reflectorupdate.fetch
        folder = io.BytesIO()
        with tarfile.open(fileobj=folder, mode='w:gz') as archive:
            info = tarfile.TarInfo('wyse-reflector/upgrade.sh')
            info.size = 2
            archive.addfile(info, io.BytesIO(b'#\n'))
        self.bundle = folder.getvalue()
        self.sums = f'{hashlib.sha256(self.bundle).hexdigest()}  wyse-reflector-v0.2.0.tar.gz\n'
        asset = [{'name': n, 'state': 'uploaded', 'browser_download_url': n} for n in ('wyse-reflector-v0.2.0.tar.gz', 'SHA256SUMS')]
        self.releases = [{'tag_name': 'v0.3.0', 'assets': []}, {'tag_name': 'v0.9.0', 'draft': True, 'assets': asset}, {'tag_name': 'v0.2.0', 'assets': asset}]
        reflectorupdate.fetch = lambda url, *a, **k: (json.dumps(self.releases).encode() if 'releases' in url else self.sums.encode() if url == 'SHA256SUMS' else self.bundle)
        reflectorupdate.VERSION.parent.mkdir(parents=True, exist_ok=True)
        reflectorupdate.VERSION.write_text('v0.1.0\n')

    def tearDown(self):
        reflectorupdate.fetch = self.real
        reflectorupdate.VERSION.unlink(missing_ok=True)

    def test_unfinished_release_is_ignored(self):
        self.assertEqual(reflectorupdate.check()['latest'], 'v0.2.0')
        self.assertTrue(reflectorupdate.check()['update'])

    def test_install(self):
        self.assertEqual(reflectorupdate.install(lambda _: None, FakeSystem()), 'Installed v0.2.0.')

    def test_bad_checksum(self):
        self.sums = self.sums.replace(self.sums[0], 'z')
        with self.assertRaisesRegex(reflectorupdate.UpdateError, 'checksum'):
            reflectorupdate.install(lambda _: None, FakeSystem())

    def test_failed_install_restores(self):
        self.addCleanup(setattr, reflectorupdate, 'healthy', reflectorupdate.healthy)
        reflectorupdate.healthy = lambda units, run: True
        calls = []

        def run(args, **_):
            calls.append(args)
            if args[0] == 'sh':
                reflectorupdate.VERSION.write_text('broken')
                return Result(1, '', 'no good')
            return Result()
        with self.assertRaisesRegex(reflectorupdate.UpdateError, 'put back'):
            reflectorupdate.install(lambda _: None, run)
        self.assertEqual(reflectorupdate.VERSION.read_text().strip(), 'v0.1.0')
        for unit in reflectorupdate.SERVICES:
            refresh = next(i for i, c in enumerate(calls) if c[0] == 'python3')
            self.assertLess(calls.index(['systemctl', 'reset-failed', unit]), refresh)
            self.assertLess(refresh, calls.index(['systemctl', 'restart', unit]))

    def test_rollback_reports_settings_that_failed(self):
        self.addCleanup(setattr, reflectorupdate, 'healthy', reflectorupdate.healthy)
        reflectorupdate.healthy = lambda units, run: True
        with self.assertRaisesRegex(reflectorupdate.UpdateError, 'not everything started'):
            reflectorupdate.install(lambda _: None, lambda args, **_: Result(1 if args[0] in ('sh', 'python3') else 0))


class Helper(threading.Thread):
    """Does what wyse-reflector-apply does, without root or systemd."""

    def __init__(self):
        super().__init__(daemon=True)
        self.system = FakeSystem()

    def run(self):
        path = dashboard.REQUESTS / 'request.json'
        while True:
            time.sleep(0.02)
            if not path.exists():
                continue
            request = json.loads(path.read_text(encoding='utf-8'))
            path.unlink()
            ok, message = True, 'done'
            try:
                kind = request['kind']
                if kind == 'password':
                    dashboard.PASSWORD_FILE.parent.mkdir(parents=True, exist_ok=True)
                    dashboard.PASSWORD_FILE.write_text(request['hash'])
                elif kind == 'settings':
                    tunnel = conf.parse_tunnel(request['tunnel_text']) if request['tunnel_text'].strip() else conf.load_tunnel()
                    values, errors = conf.validate(request['form'], bool(tunnel))
                    assert not errors, errors
                    conf.apply(values, tunnel, self.system, answers)
                elif kind == 'backup':
                    (dashboard.REQUESTS / f"{request['id']}.backup").write_text(conf.make_backup(request['passphrase']))
                elif kind == 'restore':
                    conf.restore_backup(request['file'], request['passphrase'], self.system, answers)
            except Exception as error:
                ok, message = False, repr(error)
            target = dashboard.RESULTS / f"{request['id']}.json"
            target.with_suffix('.new').write_text(json.dumps({'ok': ok, 'message': message}))
            os.replace(target.with_suffix('.new'), target)


class Browser:
    def __init__(self, port):
        self.port, self.cookie, self.page, self.status, self.headers = port, '', '', 0, {}

    def ask(self, method, path, form=None, **headers):
        link = http.client.HTTPConnection('127.0.0.1', self.port, timeout=30)
        body = urlencode(form) if form is not None else None
        sent = {'Cookie': self.cookie, 'Content-Type': 'application/x-www-form-urlencoded', **headers}
        link.request(method, path, body, sent)
        reply = link.getresponse()
        self.status, self.headers, self.page = reply.status, dict(reply.getheaders()), reply.read().decode('utf-8', 'replace')
        if 'Set-Cookie' in self.headers:
            self.cookie = self.headers['Set-Cookie'].split(';')[0]
        link.close()
        return self

    def get(self, path, **headers):
        return self.ask('GET', path, **headers)

    def post(self, path, form, **headers):
        found = re.search(r'name="csrf" value="([^"]+)"', self.page)
        return self.ask('POST', path, {**({'csrf': found[1]} if found else {}), **form}, **headers)

    def finish(self):
        found = re.search(r'data-id="([0-9a-f]+)"', self.page)
        assert found, self.page[-1500:]
        for _ in range(200):
            self.get('/result?id=' + found[1])
            if self.status == 200:
                return json.loads(self.page)
            time.sleep(0.05)
        raise AssertionError('no result')


class Web(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        dashboard.REQUESTS.mkdir(parents=True, exist_ok=True)
        dashboard.RESULTS.mkdir(parents=True, exist_ok=True)
        Helper().start()
        cls.server = dashboard.Server(('127.0.0.1', 0), dashboard.Handler, 48)
        cls.outside = dashboard.Server(('127.0.0.1', 0), dashboard.PublicHandler, 24)
        for server in (cls.server, cls.outside):
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def setUp(self):
        clean_root()
        dashboard.PASSWORD_FILE.unlink(missing_ok=True)
        dashboard.SESSIONS.end()
        dashboard.SESSIONS.failures.clear()
        now = time.time()
        collector.write_json(dashboard.STATUS, {'updated': now, 'journal': True, 'tunnel': {'handshake': now}, 'calls': [
            {'mode': 'p25', 'station': '<b>X</b>', 'node': 'N0CALL', 'target': 'TG 12345', 'started': now - 60, 'seconds': 4.2, 'result': 'end'}], 'modes': {
            m: {'unit': 'active', 'refcheck': 0, 'active': None, 'linked': [{'callsign': 'N0CALL', 'address': '203.0.113.9:4000', 'since': now}]} for m in conf.MODES}})
        self.b = Browser(self.server.server_address[1])

    def sign_up(self):
        self.b.get('/setup').post('/setup/password', {'password': 'correct horse', 'repeat': 'correct horse'})
        self.assertEqual((self.b.status, self.b.headers['Location']), (303, '/setup'))
        return self.b.get('/setup')

    def reflectors(self):
        return {k: v for k, v in FORM.items() if k != 'access'}

    def set_up(self, internet=None):
        self.sign_up()
        self.b.get('/setup?step=reflectors').post('/setup?step=reflectors', self.reflectors())
        self.assertEqual(self.b.headers.get('Location'), '/setup?step=internet', self.b.page[-800:])
        self.b.get('/setup?step=internet').post('/setup?step=internet', internet or {'access': 'local'})
        self.assertEqual(self.b.headers.get('Location'), '/setup?step=review', re.findall('class="error">[^<]*', self.b.page))
        self.b.get('/setup?step=review').post('/setup?step=review', {})
        answer = self.b.finish()
        self.assertTrue(answer['ok'], answer)

    def test_wizard(self):
        self.assertEqual(self.b.get('/').headers['Location'], '/setup')
        self.b.get('/setup').post('/setup/password', {'password': 'short', 'repeat': 'short'})
        self.assertIn('8 or more', self.b.page)
        self.sign_up()
        self.b.get('/setup?step=reflectors').post('/setup?step=reflectors', {'callsign': 'N0CALL'})
        self.assertIn('Turn on at least one reflector', self.b.page)
        self.b.get('/setup?step=reflectors').post('/setup?step=reflectors', self.reflectors())
        self.b.get('/setup?step=internet').post('/setup?step=internet', {'access': '44net', 'tunnel_text': 'junk'})
        self.assertIn('does not look like a WireGuard', self.b.page)
        self.b.post('/setup?step=internet', {'access': '44net', 'tunnel_text': WG})
        self.b.get('/setup?step=review')
        self.assertIn('44.128.0.10', self.b.page)
        self.assertNotIn(KEY, self.b.page)
        self.b.post('/setup?step=review', {})
        self.assertTrue(self.b.finish()['ok'])
        self.assertEqual(self.b.get('/setup').headers['Location'], '/config')
        self.b.get('/register')
        self.assertIn('44.128.0.10', self.b.page)
        self.b.get('/')
        self.assertIn('127.0.0.1:8080', self.b.page)
        self.assertIn('2 NODES LINKED', self.b.page)
        self.assertIn('&lt;b&gt;X&lt;/b&gt;', self.b.page)
        self.assertNotIn('203.0.113.9', self.b.page)
        self.assertNotIn(KEY, self.b.get('/config').page)

    def test_backup_to_a_new_device(self):
        self.set_up({'access': '44net', 'tunnel_text': WG})
        before = conf.load()
        self.b.get('/maintain').post('/backup', {'passphrase': 'one', 'repeat': 'two'})
        self.assertEqual(self.b.status, 400)
        self.b.post('/backup', {'passphrase': 'backup password', 'repeat': 'backup password'})
        self.assertIn('attachment; filename="wyse-reflector-n0call-', self.b.headers['Content-Disposition'])
        saved = self.b.page
        self.assertNotIn(KEY, saved)
        self.assertEqual(list(dashboard.REQUESTS.glob('*.backup')), [])
        # A new device: nothing set up, another password.
        clean_root()
        dashboard.PASSWORD_FILE.unlink()
        dashboard.SESSIONS.end()
        self.sign_up().post('/restore', {'file': saved, 'passphrase': 'wrong'})
        self.assertIn('backup password is wrong', self.b.page)
        self.b.post('/restore', {'file': saved, 'passphrase': 'backup password'})
        self.assertTrue(self.b.finish()['ok'])
        self.assertEqual(conf.load(), before)
        self.assertIn(KEY, conf.WIREGUARD.read_text())

    def test_settings(self):
        self.set_up()
        page = self.b.get('/config').page
        self.b.post('/config', {**FORM, 'p25_tg': '20'})
        self.assertEqual(self.b.status, 400)
        self.assertIn('20 is reserved', self.b.page)
        self.b.page = page
        self.b.post('/config', {**FORM, 'ysf_name': 'Renamed', 'blocklist': 'N0*'})
        self.assertTrue(self.b.finish()['ok'])
        self.assertEqual((conf.load()['ysf_name'], conf.load()['blocklist']), ('Renamed', 'N0*\n'))
        for path in ('/register', '/maintain', '/status', '/nodes.json'):
            self.assertEqual(self.b.get(path).status, 200, path)
        self.b.get('/maintain').post('/restore', {'file': 'x'})
        self.assertIn('Tick the box', self.b.page)

    def test_protection(self):
        port = self.server.server_address[1]
        self.set_up()
        stranger = Browser(port)
        for path in ('/config', '/maintain', '/register'):
            self.assertIn('Sign in', stranger.get(path).page)
        self.assertEqual(stranger.get('/result?id=' + '0' * 16).status, 403)
        stranger.post('/backup', {'csrf': 'x'})
        self.assertEqual((stranger.status, stranger.headers['Location']), (303, '/config'))
        stranger.post('/setup/password', {'password': 'taken over', 'repeat': 'taken over'})
        self.assertEqual(stranger.headers['Location'], '/setup')
        # The session cookie alone is not enough, nor is another site's form, nor another site's name for us.
        self.assertEqual(self.b.ask('POST', '/config', {**FORM, 'csrf': 'bad'}).status, 303)
        self.assertEqual(self.b.get('/config').post('/config', FORM, Origin='http://evil.example').status, 403)
        self.assertEqual(self.b.get('/config', Host='evil.example').status, 403)
        for path in ('/etc/passwd', '/../x', '/result?id=../../x', '/setup/password'):
            self.assertNotIn('root:', stranger.get(path).page)
        for _ in range(2):
            stranger.post('/login', {'password': 'guess'})
        self.assertIn('Incorrect', stranger.page)

    def test_new_password_from_the_shell_signs_out(self):
        self.set_up()
        self.assertNotIn('Sign in</h1>', self.b.get('/config').page)
        dashboard.PASSWORD_FILE.write_text(conf.hash_password('another password'))
        self.assertIn('Sign in</h1>', self.b.get('/config').page)

    def test_password_changed_during_sign_in(self):
        self.set_up()
        problem, checked = dashboard.SESSIONS.check('192.0.2.9', 'correct horse')
        self.assertEqual(problem, '')
        dashboard.PASSWORD_FILE.write_text(conf.hash_password('another password'))
        self.assertIsNone(dashboard.SESSIONS.get(dashboard.SESSIONS.create(checked)))

    def test_no_data_is_not_stopped(self):
        self.set_up()
        self.assertIn('Running</span>', self.b.get('/').page)
        dashboard.STATUS.unlink()
        self.assertIn('Unknown</span>', self.b.get('/').page)
        self.assertNotIn('Not running', self.b.page)
        self.assertNotIn('0 NODES', self.b.page)

    def test_public_page(self):
        out = Browser(self.outside.server_address[1])
        self.assertEqual(out.get('/').status, 404)
        self.set_up({'access': 'forward', 'public_host': 'reflector.example.org'})
        self.assertEqual(out.get('/').status, 404)
        self.b.get('/config').post('/config', {**FORM, 'access': 'forward', 'public_host': 'reflector.example.org', 'public_page': 'on'})
        self.assertTrue(self.b.finish()['ok'])
        self.assertEqual(out.get('/').status, 200)
        self.assertIn('reflector.example.org port 41000', out.page)
        for word in ('/config', 'CPU', '203.0.113.9', '127.0.0.1'):
            self.assertNotIn(word, out.page)
        for path in ('/config', '/setup', '/login', '/maintain', '/healthz', '/result?id=update'):
            self.assertEqual(out.get(path).status, 404, path)
        self.assertEqual(out.post('/login', {'password': 'correct horse'}).status, 403)

    def test_local_names(self):
        for good in ('192.168.1.5:8080', 'wysereflector:8080', 'x.local', 'x.lan:8080', '[::1]:8080', 'x.home.arpa'):
            self.assertTrue(dashboard.local_name(good), good)
        for bad in ('evil.example', 'evil.example:8080', '192.168.1.5.evil.example', 'x.local.evil.example'):
            self.assertFalse(dashboard.local_name(bad), bad)


if __name__ == '__main__':
    unittest.main()

"""Settings for the Wyse Reflector: checking them, writing the files made from them, and backups.

settings.json holds everything except secrets. The 44Net tunnel (with its private key) is in
44net.json, readable by root only. The reflectors' .ini files, the WireGuard configuration and
the tunnel's firewall are always generated from those two, never edited.

The web page uses load(), form_values(), validate() and probe(); apply(), make_backup() and
restore_backup() need root and run from wyse-reflector-apply or the wyse-reflector command.
"""
import base64
import binascii
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(os.environ.get('WYSE_REFLECTOR_ROOT', '/'))
CONFIG = ROOT / 'etc/wyse-reflector'
SETTINGS = CONFIG / 'settings.json'
TUNNEL = CONFIG / '44net.json'
FIREWALL = CONFIG / '44net.nft'
BLOCKLIST = CONFIG / 'blocklist.txt'
WIREGUARD = ROOT / 'etc/wireguard/wyse44net.conf'
VERSION_FILE = ROOT / 'usr/local/lib/wyse-reflector/VERSION'
INTERFACE = 'wyse44net'
TUNNEL_UNIT = f'wg-quick@{INTERFACE}.service'
TUNNEL_TIMER = 'wyse-reflector-tunnel.timer'
TUNNEL_TABLE = 44044     # The tunnel's own routing table and packet mark, so its rules can be recognised.
WEB_PORT, PUBLIC_PORT = 8080, 8081

MODES = ('p25', 'ysf', 'nxdn')
LABELS = {'p25': 'P25', 'ysf': 'YSF', 'nxdn': 'NXDN'}
UNITS = {m: f'wyse-{m}reflector.service' for m in MODES}
INI = {m: CONFIG / f'{LABELS[m]}Reflector.ini' for m in MODES}
ACCESS = ('local', 'forward', '44net')

DEFAULTS = {
    'configured': False,
    'title': '', 'callsign': '',
    'p25_enabled': False, 'p25_name': '', 'p25_tg': '', 'p25_port': '41000',
    'ysf_enabled': False, 'ysf_name': '', 'ysf_desc': '', 'ysf_id': '', 'ysf_port': '42000',
    'nxdn_enabled': False, 'nxdn_name': '', 'nxdn_tg': '', 'nxdn_port': '41400',
    'access': 'local', 'public_host': '', 'public_page': False,
    'blocklist': '',
    'tunnel_address': '',           # shown on the pages; copied from the tunnel by apply()
}
FIELDS = tuple(k for k in DEFAULTS if k not in ('configured', 'tunnel_address'))
CHECKBOXES = tuple(k for k in FIELDS if isinstance(DEFAULTS[k], bool))

# Numbers DVRef keeps for itself, from its P25 list and its NXDN form.
RESERVED = {'p25': {*range(1, 11), 20, 9999, 10999}, 'nxdn': {*range(1, 11), 20, 9999}}
MAX_BLOCKLIST = 32 * 1024
MAX_TUNNEL = 16 * 1024
MAX_BACKUP = 128 * 1024
AMPRNET = (ipaddress.ip_network('44.0.0.0/9'), ipaddress.ip_network('44.128.0.0/10'))


class ConfigError(Exception):
    """A problem to show to the user as it is."""


# -- reading and checking ------------------------------------------------------------------

def load():
    try:
        stored = json.loads(SETTINGS.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        stored = {}
    if not isinstance(stored, dict):
        stored = {}
    return {k: stored[k] if isinstance(stored.get(k), type(v)) else v for k, v in DEFAULTS.items()}


def form_values(settings):
    """Settings as the text a web form holds."""
    return {k: ('on' if settings[k] else '') if k in CHECKBOXES else settings[k] for k in FIELDS}


def enabled(settings):
    return [m for m in MODES if settings[f'{m}_enabled']]


def names(settings):
    """The enabled reflectors in words: P25, YSF and NXDN."""
    words = [LABELS[m] for m in enabled(settings)]
    return ' and '.join(filter(None, (', '.join(words[:-1]), words[-1])))


def number(settings, mode):
    """The talkgroup or YSF number shown for a reflector."""
    return settings['ysf_id' if mode == 'ysf' else f'{mode}_tg']


def _host_ok(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    labels = host.rstrip('.').split('.')
    return (len(host) <= 253 and len(labels) > 1 and not labels[-1].isdigit()
            and all(re.fullmatch(r'(?!-)[A-Za-z0-9-]{1,63}(?<!-)', part) for part in labels))


def validate(form, have_tunnel=False):
    """(settings, errors) from form text. have_tunnel: a 44Net tunnel is stored or being added."""
    text = {k: str(form.get(k) or '').strip() for k in FIELDS}
    values, errors = dict(DEFAULTS), {}
    for name in CHECKBOXES:
        values[name] = text[name].lower() in ('on', '1', 'true', 'yes')

    values['callsign'] = text['callsign'].upper()
    if not re.fullmatch(r'(?=.*\d)(?=.*[A-Z])[A-Z0-9]{3,8}', values['callsign']):
        errors['callsign'] = 'Enter your amateur callsign, letters and numbers only.'

    def name(field, size, required=True):
        value = re.sub(r' +', ' ', text[field])
        values[field] = value
        if not value:
            if required:
                errors[field] = 'Enter a name.'
        elif len(value) > size:
            errors[field] = f'Use {size} characters or fewer.'
        elif not re.fullmatch(r"[A-Za-z0-9 ./+&()'!_-]+", value):
            errors[field] = "Use plain letters, numbers, spaces and . / + & ( ) ' ! _ - only."

    def whole(field, low, high, message):
        values[field] = text[field]
        if not re.fullmatch(r'\d{1,6}', text[field]) or not low <= int(text[field]) <= high:
            errors[field] = message
            return None
        values[field] = str(int(text[field]))
        return int(text[field])

    name('title', 24, required=False)
    if not values['title'] and 'title' not in errors:
        values['title'] = values['callsign'][:24]

    ports = {}
    for mode in MODES:
        port = f'{mode}_port'
        if not values[f'{mode}_enabled']:
            # Keep what was typed for a mode that is off, but never let it block saving.
            quiet = dict(errors)
            name(f'{mode}_name', 16, required=False)
            if mode == 'ysf':
                name('ysf_desc', 14, required=False)
            digits = 'ysf_id' if mode == 'ysf' else f'{mode}_tg'
            values[digits] = text[digits] if re.fullmatch(r'\d{1,5}', text[digits]) else ''
            values[port] = text[port] if re.fullmatch(r'\d{4,5}', text[port]) and 1024 <= int(text[port]) <= 65535 else DEFAULTS[port]
            for field in set(errors) - set(quiet):
                values[field] = ''
            errors = quiet
            continue
        name(f'{mode}_name', 16)
        if mode == 'ysf':
            name('ysf_desc', 14, required=False)
            if text['ysf_id']:
                values['ysf_id'] = text['ysf_id']
                if not re.fullmatch(r'\d{5}', text['ysf_id']) or int(text['ysf_id']) == 0:
                    errors['ysf_id'] = 'A YSF number is 5 digits. Leave it blank if you do not have one yet.'
        else:
            tg = whole(f'{mode}_tg', 1, 65534, 'Enter a talkgroup from 11 to 65534.')
            if tg in RESERVED[mode]:
                errors[f'{mode}_tg'] = f'{tg} is reserved. Pick another talkgroup.'
        value = whole(port, 1024, 65535, 'Enter a port from 1024 to 65535.')
        if value in (WEB_PORT, PUBLIC_PORT):
            errors[port] = f'{value} is used by this page. Pick another port.'
        elif value in ports:
            errors[port] = f'{LABELS[ports[value]]} already uses port {value}.'
        elif value:
            ports[value] = mode
    if not enabled(values):
        errors['modes'] = 'Turn on at least one reflector.'

    values['access'] = text['access'] or 'local'
    values['public_host'] = text['public_host'].lower()
    if values['access'] not in ACCESS:
        errors['access'] = 'Choose how the reflector is reached.'
        values['access'] = 'local'
    if values['public_host'] and not _host_ok(values['public_host']):
        errors['public_host'] = 'Enter a name such as reflector.example.org, or an IP address, without http:// or a port.'
    elif values['access'] == 'forward' and not values['public_host']:
        errors['public_host'] = 'Enter the internet name or address people will connect to.'
    if values['access'] == '44net' and not have_tunnel:
        errors['tunnel_text'] = 'Add the WireGuard configuration from 44Net Connect.'

    values['blocklist'], problem = check_blocklist(form.get('blocklist') or '')
    if problem:
        errors['blocklist'] = problem
    values['configured'] = True
    return values, errors


def check_blocklist(text):
    lines = [line.rstrip() for line in str(text).replace('\r\n', '\n').replace('\r', '\n').split('\n')]
    text = '\n'.join(lines).strip('\n')
    text = text + '\n' if text else ''
    if len(text.encode('utf-8')) > MAX_BLOCKLIST:
        return text[:MAX_BLOCKLIST], 'The block list is too long.'
    for count, line in enumerate(lines, 1):
        entry = line.split('#', 1)[0].split()
        if entry and not re.fullmatch(r'[A-Za-z0-9/-]{0,12}\*?', entry[0]):
            return text, f'Line {count}: “{entry[0][:20]}” is not a callsign or ID.'
        if len(line) > 200 or any(ord(c) < 32 and c != '\t' for c in line):
            return text, f'Line {count} is too long or has characters that cannot be used.'
    return text, ''


# -- 44Net tunnel ----------------------------------------------------------------------------

def _key(value):
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (binascii.Error, ValueError):
        return False


def parse_tunnel(text):
    """The settings we use from a WireGuard file. wg-quick files can hold commands that run as
    root (PreUp, PostUp...), so the file is never installed: known values are checked, everything
    else is dropped, and render_tunnel() writes a new one."""
    if len(text) > MAX_TUNNEL:
        raise ConfigError('That file is too long to be a WireGuard configuration.')
    section, found, peers = '', {}, 0
    for raw in text.replace('\r', '\n').split('\n'):
        line = raw.split('#', 1)[0].strip().lstrip('\ufeff')
        if not line:
            continue
        if line.startswith('['):
            section = line.strip('[] ').lower()
            peers += section == 'peer'
            continue
        key, equals, value = line.partition('=')
        if not equals or section not in ('interface', 'peer'):
            raise ConfigError('This does not look like a WireGuard configuration.')
        key, value = (section, key.strip().lower()), value.strip()
        if key in (('interface', 'address'), ('peer', 'allowedips')) and key in found:
            value = f'{found[key]}, {value}'
        found[key] = value
    if peers != 1 or ('interface', 'privatekey') not in found:
        raise ConfigError('This does not look like a 44Net Connect configuration: it needs one [Interface] '
                          'with a PrivateKey and one [Peer].')
    return check_tunnel({
        'private_key': found[('interface', 'privatekey')],
        'addresses': [a.strip() for a in found.get(('interface', 'address'), '').split(',') if a.strip()],
        'mtu': found.get(('interface', 'mtu'), '1380'),
        'public_key': found.get(('peer', 'publickey'), ''),
        'preshared_key': found.get(('peer', 'presharedkey'), ''),
        'endpoint': found.get(('peer', 'endpoint'), ''),
        'allowed': [a.strip() for a in found.get(('peer', 'allowedips'), '').split(',') if a.strip()],
        'keepalive': found.get(('peer', 'persistentkeepalive'), '25'),
    })


def check_tunnel(tunnel):
    """A clean tunnel from untrusted values (an uploaded file or a backup)."""
    if not isinstance(tunnel, dict):
        raise ConfigError('The 44Net tunnel is not readable.')

    def text(name):
        value = tunnel.get(name)
        return str(value).strip() if isinstance(value, (str, int)) else ''

    clean = {n: text(n) for n in ('private_key', 'public_key', 'preshared_key', 'endpoint')}
    if not _key(clean['private_key']) or not _key(clean['public_key']) or (
            clean['preshared_key'] and not _key(clean['preshared_key'])):
        raise ConfigError('A key in the WireGuard configuration is missing or damaged. Download it again from 44Net Connect.')
    try:
        addresses = [ipaddress.ip_interface(a) for a in tunnel.get('addresses') or []]
        allowed = [ipaddress.ip_network(a, strict=False) for a in tunnel.get('allowed') or []]
    except (TypeError, ValueError):
        raise ConfigError('An address in the WireGuard configuration is not valid.') from None
    if not any(a.version == 4 and any(a.ip in net for net in AMPRNET) for a in addresses):
        raise ConfigError('This WireGuard configuration has no 44Net address (44.x.x.x).')
    if ipaddress.ip_network('0.0.0.0/0') not in allowed:
        raise ConfigError('This tunnel only carries some addresses. In 44Net Connect, use a configuration whose '
                          'AllowedIPs include 0.0.0.0/0, or replies to stations on the internet are lost.')
    # Without an internet IPv6 address in the tunnel, routing IPv6 into it would only lose it.
    if not any(a.version == 6 and not a.ip.is_link_local for a in addresses):
        allowed = [n for n in allowed if n.version == 4]
        # A link-local address is no use here, and stops the tunnel starting where IPv6 is turned off.
        addresses = [a for a in addresses if a.version == 4]
    host, _, port = clean['endpoint'].rpartition(':')
    bare = host[1:-1] if host.startswith('[') and host.endswith(']') else host
    if not port.isdigit() or not 1 <= int(port) <= 65535 or not _host_ok(bare):
        raise ConfigError('The Endpoint in the WireGuard configuration is not valid.')
    mtu, keepalive = text('mtu') or '1380', text('keepalive') or '25'
    if not mtu.isdigit() or not 1280 <= int(mtu) <= 1500:
        raise ConfigError('The MTU in the WireGuard configuration is not valid.')
    if not keepalive.isdigit() or int(keepalive) > 65535:
        keepalive = '25'
    # A keepalive of 0 lets the home router forget the tunnel, and incoming stations are lost.
    return {**clean, 'addresses': [str(a) for a in addresses], 'allowed': [str(n) for n in allowed],
            'mtu': int(mtu), 'keepalive': int(keepalive) or 25}


def tunnel_address(tunnel):
    return next((str(i.ip) for i in map(ipaddress.ip_interface, tunnel['addresses'])
                 if i.version == 4 and any(i.ip in net for net in AMPRNET)), '')


def load_tunnel():
    try:
        return check_tunnel(json.loads(TUNNEL.read_text(encoding='utf-8')))
    except (OSError, ValueError, ConfigError):
        return None


def render_tunnel(tunnel):
    preshared = f"PresharedKey = {tunnel['preshared_key']}\n" if tunnel['preshared_key'] else ''
    return (f"# Written by Wyse Reflector; changes here are lost.\n[Interface]\nPrivateKey = {tunnel['private_key']}\n"
            f"Address = {', '.join(tunnel['addresses'])}\nMTU = {tunnel['mtu']}\nFwMark = {TUNNEL_TABLE}\n"
            # The firewall goes up first; if it cannot, the tunnel does not start.
            f"PreUp = /usr/sbin/nft -f {'/' + FIREWALL.relative_to(ROOT).as_posix()}\n\n"
            f"[Peer]\nPublicKey = {tunnel['public_key']}\n{preshared}Endpoint = {tunnel['endpoint']}\n"
            f"AllowedIPs = {', '.join(tunnel['allowed'])}\nPersistentKeepalive = {tunnel['keepalive']}\n")


def render_firewall(settings):
    ports = ', '.join(settings[f'{m}_port'] for m in enabled(settings))
    page = f'\n        tcp dport {PUBLIC_PORT} accept' if settings['public_page'] else ''
    return f"""# Written by Wyse Reflector; changes here are lost.
# From the 44Net tunnel, only the reflectors can be reached.
table inet wyse_reflector {{}}
delete table inet wyse_reflector
table inet wyse_reflector {{
    chain input {{
        type filter hook input priority filter; policy accept;
        iifname != "{INTERFACE}" accept
        ct state established,related accept
        meta l4proto {{ icmp, ipv6-icmp }} accept
        udp dport {{ {ports} }} accept{page}
        drop
    }}
    chain forward {{
        type filter hook forward priority filter; policy accept;
        iifname "{INTERFACE}" drop
    }}
}}
"""


def render_ini(settings, mode):
    general = f"[General]\n{'TG=' + settings['nxdn_tg'] + chr(10) if mode == 'nxdn' else ''}Daemon=0\n\n"
    if mode == 'ysf':
        ident = f"Id={settings['ysf_id']}\n" if settings['ysf_id'] else ''
        about = f"[Info]\n{ident}Name={settings['ysf_name']}\nDescription={settings['ysf_desc'] or settings['callsign']}\n\n"
    else:
        about = '[Id Lookup]\nName=/dev/null\nTime=0\n\n'
    return ('# Written by Wyse Reflector; changes here are lost.\n' + general + about +
            f'[Log]\nDisplayLevel=1\nFileLevel=0\nFilePath=/tmp\nFileRoot={LABELS[mode]}Reflector\nFileRotate=0\n\n'
            f"[Network]\nPort={settings[f'{mode}_port']}\nDebug=0\n\n"
            f"[Block List]\nFile={'/' + BLOCKLIST.relative_to(ROOT).as_posix()}\nTime=1\n")


# -- asking a reflector whether it answers ---------------------------------------------------

PROBE_NAME = 'SELFTEST'


def probe(settings, mode, host='127.0.0.1', timeout=1.0, tries=3):
    """True when a reflector answers the request DVRef's checker (RefCheck) sends."""
    name = PROBE_NAME.ljust(10).encode('ascii')
    if mode == 'ysf':
        ask, leave = b'YSFS' + b' ' * 10, b''
    elif mode == 'p25':
        ask, leave = b'\xf0' + name, b'\xf1' + name
    else:
        tg = int(settings['nxdn_tg']).to_bytes(2, 'big')
        ask, leave = b'NXDNP' + name + tg, b'NXDNU' + name + tg
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, int(settings[f'{mode}_port'])))
            for _ in range(tries):
                try:
                    sock.send(ask)
                    reply = sock.recv(256)
                except ConnectionRefusedError:
                    time.sleep(timeout / 4)
                    continue
                except TimeoutError:
                    continue
                if leave:
                    sock.send(leave)
                return reply[:4] == ask[:4] if mode != 'p25' else reply[:1] == b'\xf0'
    except (OSError, ValueError):
        pass
    return False


# -- applying (root) -------------------------------------------------------------------------

def write_file(path, text, mode=0o644):
    """Replace path in one step. Returns whether its contents changed."""
    data = text.encode('utf-8')
    try:
        if path.read_bytes() == data:
            path.chmod(mode)
            return False
    except OSError:
        pass
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.new-')
    try:
        os.chmod(temp, mode)
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise
    return True


def _systemctl(run, *args, check=True):
    try:
        result = run(['systemctl', *args], capture_output=True, text=True, timeout=90, check=False)
    except subprocess.TimeoutExpired:
        raise ConfigError(f"systemctl {' '.join(args)} took too long.") from None
    if check and result.returncode:
        raise ConfigError(f"systemctl {' '.join(args)} failed: {(result.stderr or '').strip()[-300:]}")
    return (result.stdout or '').strip()


def _active(run, unit):
    return _systemctl(run, 'is-active', unit, check=False) == 'active'


def _tunnel_rules(run):
    """What wg-quick adds besides the interface, if still there: routing rules and nft tables."""
    def lines(*args):
        return (run([*args], capture_output=True, text=True, timeout=30, check=False).stdout or '').splitlines()
    rules = [family for family in ('-4', '-6') for line in lines('ip', family, 'rule', 'show')
             if line.split()[-2:] == ['lookup', str(TUNNEL_TABLE)]]
    tables = [line.split()[1:] for line in lines('nft', 'list', 'tables') if line.split()[-1:] == [f'wg-quick-{INTERFACE}']]
    return rules, tables


def _stop_tunnel(run):
    """Take the tunnel down and make sure it is gone. wg-quick needs the tunnel's file for this, so
    it comes before the file is changed or removed; the firewall is only removed afterwards."""
    _systemctl(run, 'stop', TUNNEL_UNIT, check=False)

    def there():
        return run(['ip', 'link', 'show', INTERFACE], capture_output=True, text=True, timeout=30, check=False).returncode == 0
    if there():
        run(['ip', 'link', 'delete', 'dev', INTERFACE], capture_output=True, text=True, timeout=30, check=False)
    # If wg-quick could not do its part, these are left and would keep steering traffic.
    rules, tables = _tunnel_rules(run)
    for family in rules:
        for rule in (['table', 'main', 'suppress_prefixlength', '0'], ['table', str(TUNNEL_TABLE)]):
            run(['ip', family, 'rule', 'delete', *rule], capture_output=True, text=True, timeout=30, check=False)
    for table in tables:
        run(['nft', 'delete', 'table', *table], capture_output=True, text=True, timeout=30, check=False)
    if there() or ((rules or tables) and any(_tunnel_rules(run))):
        raise ConfigError('The 44Net tunnel could not be stopped. Restart the device and try again.')


def _start_tunnel(run, tries=45):
    """Start the tunnel and say why if it fails. systemd keeps retrying it, so waiting for
    systemctl itself could take forever."""
    _stop_tunnel(run)
    _systemctl(run, 'reset-failed', TUNNEL_UNIT, check=False)
    # Whoever saves the settings came over the network, so do not wait for a sign that it is up.
    _systemctl(run, 'start', '--no-block', '--job-mode=ignore-dependencies', TUNNEL_UNIT)
    for _ in range(tries):
        if _active(run, TUNNEL_UNIT):
            return
        state = _systemctl(run, 'show', '-p', 'SubState', '--value', TUNNEL_UNIT, check=False)
        if state == 'failed' or state.startswith('auto-restart'):
            log = run(['journalctl', '-u', TUNNEL_UNIT, '-n', '12', '-o', 'cat', '--no-pager'], capture_output=True, text=True, timeout=30, check=False)
            # wg-quick echoes its commands after [#]; the rest are messages.
            said = [x for x in (log.stdout or '').splitlines() if x.strip() and not x.startswith('[#]') and TUNNEL_UNIT not in x]
            raise ConfigError(f"The 44Net tunnel did not start: {' '.join(said)[-300:] or 'no reason given'}")
        time.sleep(1)
    raise ConfigError('The 44Net tunnel did not start in time. Check the internet connection and the Endpoint in the WireGuard configuration.')


def _files(settings, tunnel):
    """Every generated file: path -> (text or None to remove it, mode)."""
    use_tunnel = settings['access'] == '44net' and tunnel
    files = {INI[m]: (render_ini(settings, m) if settings[f'{m}_enabled'] else None, 0o644) for m in MODES}
    files[BLOCKLIST] = (settings['blocklist'], 0o644)
    files[FIREWALL] = (render_firewall(settings) if use_tunnel else None, 0o644)
    files[WIREGUARD] = (render_tunnel(tunnel) if use_tunnel else None, 0o600)
    files[TUNNEL] = (json.dumps(tunnel) if tunnel else None, 0o600)
    files[SETTINGS] = (json.dumps(settings, indent=1), 0o644)
    return files


def _sync(settings, changed, run, probing=probe):
    """Bring the services in line with the files; changed is the set of paths that differ."""
    if settings['access'] == '44net':
        if FIREWALL in changed:
            result = run(['nft', '-f', str(FIREWALL)], capture_output=True, text=True, timeout=30, check=False)
            if result.returncode:
                raise ConfigError(f"The 44Net firewall was refused: {(result.stderr or '').strip()[-300:]}")
        _systemctl(run, 'enable', TUNNEL_UNIT, TUNNEL_TIMER)
        if WIREGUARD in changed or not _active(run, TUNNEL_UNIT):
            _start_tunnel(run)
        _systemctl(run, 'start', TUNNEL_TIMER)
    else:
        _stop_tunnel(run)
        _systemctl(run, 'disable', '--now', TUNNEL_UNIT, TUNNEL_TIMER, check=False)
        run(['nft', 'delete', 'table', 'inet', 'wyse_reflector'], capture_output=True, text=True, timeout=30, check=False)
    for mode in MODES:
        if not settings[f'{mode}_enabled']:
            _systemctl(run, 'disable', '--now', UNITS[mode], check=False)
    for mode in enabled(settings):
        _systemctl(run, 'enable', UNITS[mode])
        if INI[mode] in changed or not _active(run, UNITS[mode]):
            _systemctl(run, 'restart', UNITS[mode])
    for mode in enabled(settings):
        if not probing(settings, mode, tries=8):
            raise ConfigError(f"The {LABELS[mode]} reflector does not answer on UDP port {settings[f'{mode}_port']}. "
                              'Another program may be using that port.')


def apply(settings, tunnel, run=subprocess.run, probing=probe):
    """Write settings and restart what they change. If anything fails, everything is put back."""
    settings = {**settings, 'tunnel_address': tunnel_address(tunnel) if tunnel else ''}
    if settings['access'] == '44net' and not tunnel:
        raise ConfigError('Add the WireGuard configuration from 44Net Connect.')
    before = load()
    wanted = _files(settings, tunnel)
    saved = {}
    for path in wanted:
        try:
            saved[path] = path.read_bytes()
        except OSError:
            saved[path] = None
    changed = set()
    new_tunnel = wanted[WIREGUARD][0]
    try:
        if saved[WIREGUARD] is not None and saved[WIREGUARD] != (new_tunnel or '').encode('utf-8'):
            _stop_tunnel(run)
        for path, (text, mode) in wanted.items():
            if text is None:
                if saved[path] is not None:
                    path.unlink(missing_ok=True)
                    changed.add(path)
            elif write_file(path, text, mode):
                changed.add(path)
        _sync(settings, changed, run, probing)
    except Exception:
        if WIREGUARD in changed:
            try:
                _stop_tunnel(run)
            except (ConfigError, OSError, subprocess.SubprocessError):
                pass    # Its firewall stays loaded: _sync() stops here too before removing that.
        for path, (_, mode) in wanted.items():
            if saved[path] is None:
                path.unlink(missing_ok=True)
            else:
                write_file(path, saved[path].decode('utf-8'), mode)
        try:
            if before['configured']:
                _sync(before, changed, run, lambda *a, **k: True)
            else:
                _stop_tunnel(run)
                _systemctl(run, 'disable', '--now', TUNNEL_UNIT, TUNNEL_TIMER, *UNITS.values(), check=False)
        except (ConfigError, OSError, subprocess.SubprocessError):
            pass    # The first problem is the one to report.
        raise
    return settings


def refresh(run=subprocess.run):
    """After a software update: rebuild the generated files from the saved settings."""
    settings = load()
    if not settings['configured']:
        return 'not set up'
    apply(settings, load_tunnel(), run)
    return 'refreshed'


# -- backups ---------------------------------------------------------------------------------

BACKUP_FORMAT = 'wyse-reflector-backup'
BACKUP_VERSION = 1


def _cipher(passphrase, salt):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = hashlib.scrypt(passphrase.encode('utf-8'), salt=salt, n=2**15, r=8, p=1, maxmem=2**26, dklen=32)
    return AESGCM(key)


def installed_version():
    try:
        return VERSION_FILE.read_text(encoding='ascii').strip()
    except (OSError, UnicodeDecodeError):
        return ''


def make_backup(passphrase=''):
    """The text of a backup file: settings and 44Net tunnel, encrypted when a password is given.
    The settings page's own password is not in it."""
    settings = load()
    if not settings['configured']:
        raise ConfigError('Set up the reflector before saving a backup.')
    content = {'settings': {k: settings[k] for k in FIELDS}, 'tunnel': load_tunnel()}
    backup = {'format': BACKUP_FORMAT, 'version': BACKUP_VERSION, 'release': installed_version(),
              'created': dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'), 'encrypted': bool(passphrase)}
    if passphrase:
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
        sealed = _cipher(passphrase, salt).encrypt(nonce, json.dumps(content).encode('utf-8'), BACKUP_FORMAT.encode())
        backup.update({k: base64.b64encode(v).decode() for k, v in (('salt', salt), ('nonce', nonce), ('data', sealed))})
    else:
        backup['data'] = content
    return json.dumps(backup, indent=1) + '\n'


def read_backup(text, passphrase=''):
    """(settings, tunnel) from a backup file, checked like settings typed into the page."""
    if len(text) > MAX_BACKUP:
        raise ConfigError('That file is too large to be a Wyse Reflector backup.')
    try:
        backup = json.loads(text.lstrip('\ufeff'))
        if backup['format'] != BACKUP_FORMAT:
            raise ValueError
    except (ValueError, TypeError, KeyError, RecursionError):
        raise ConfigError('This is not a Wyse Reflector backup file.') from None
    if not isinstance(backup.get('version'), int) or backup['version'] > BACKUP_VERSION:
        raise ConfigError('This backup was made by a newer version. Update this reflector, then restore it.')
    content = backup.get('data')
    if backup.get('encrypted'):
        if not passphrase:
            raise ConfigError('This backup has a password. Enter it and try again.')
        try:
            salt, nonce, sealed = (base64.b64decode(backup[k], validate=True) for k in ('salt', 'nonce', 'data'))
        except (KeyError, TypeError, ValueError):
            raise ConfigError('This backup file is damaged.') from None
        from cryptography.exceptions import InvalidTag
        try:
            content = json.loads(_cipher(passphrase, salt).decrypt(nonce, sealed, BACKUP_FORMAT.encode()))
        except (InvalidTag, ValueError):
            raise ConfigError('The backup password is wrong, or the file is damaged.') from None
    if not isinstance(content, dict) or not isinstance(content.get('settings'), dict):
        raise ConfigError('This backup file is damaged.')
    tunnel = check_tunnel(content['tunnel']) if content.get('tunnel') else None
    stored = {k: content['settings'].get(k) for k in FIELDS}
    settings, errors = validate({k: ('on' if v is True else '' if v in (None, False) else v) for k, v in stored.items()}, bool(tunnel))
    if errors:
        raise ConfigError('The backup has settings that cannot be used: ' + ' '.join(errors[k] for k in sorted(errors)))
    return settings, tunnel


def restore_backup(text, passphrase='', run=subprocess.run, probing=probe):
    settings, tunnel = read_backup(text, passphrase)
    return apply(settings, tunnel, run, probing)


# -- settings page password ------------------------------------------------------------------

def hash_password(password):
    salt, rounds = secrets.token_bytes(16), 200_000
    digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, rounds)
    return f'pbkdf2_sha256${rounds}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}'


def valid_hash(text):
    return bool(re.fullmatch(r'pbkdf2_sha256\$200000\$[A-Za-z0-9+/=]{24}\$[A-Za-z0-9+/=]{44}', str(text)))

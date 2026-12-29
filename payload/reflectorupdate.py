"""Software updates from this project's GitHub releases.

A release carries wyse-reflector-<tag>.tar.gz (this software and the compiled reflectors) and
SHA256SUMS. check() needs no root and is what the settings page shows; install() runs as root:
it downloads and checks the bundle, backs up the files it replaces, runs the bundle's own
upgrade.sh and puts the backup back if that fails.

Only tagged releases are offered (vX.Y.Z, pre-releases included, drafts not).
"""
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request
from pathlib import Path

try:
    import fcntl
except ImportError:      # Windows, where the tests run: no lock
    fcntl = None

ROOT = Path(os.environ.get('WYSE_REFLECTOR_ROOT', '/'))
REPO = os.environ.get('WYSE_REFLECTOR_REPO', 'dougbram72/wyse-reflector')
API = os.environ.get('WYSE_REFLECTOR_API', 'https://api.github.com')
LIB = ROOT / 'usr/local/lib/wyse-reflector'
VERSION = LIB / 'VERSION'
WEB_PORT = 8080
BACKUPS = ROOT / 'var/backups/wyse-reflector'
WORK = ROOT / 'var/tmp'
LOG = ROOT / 'var/log/wyse-reflector-update.log'
LOCK = ROOT / 'run/wyse-reflector-update.lock'
MAX_DOWNLOAD = 60 * 1024 * 1024
KEEP_BACKUPS = 3
INSTALL_TIMEOUT = 900
# What a release replaces. Settings are not touched, so they are not in this backup.
FILES = ('usr/local/lib/wyse-reflector', 'usr/local/sbin/wyse-reflector*', 'etc/systemd/system/wyse-*',
         'etc/systemd/system/wg-quick@wyse44net.service.d', 'etc/sysusers.d/wyse-reflector.conf',
         'etc/tmpfiles.d/wyse-reflector.conf', 'etc/issue.d/wyse-reflector.issue')
SERVICES = ('wyse-reflector-collector.service', 'wyse-reflector-web.service', 'wyse-p25reflector.service',
            'wyse-ysfreflector.service', 'wyse-nxdnreflector.service')


class UpdateError(Exception):
    pass


def parse_version(text):
    found = re.fullmatch(r'v?(\d+)\.(\d+)\.(\d+)', str(text or '').strip())
    return tuple(map(int, found.groups())) if found else None


def fetch(url, limit=MAX_DOWNLOAD, timeout=30):
    request = urllib.request.Request(url, headers={'User-Agent': 'wyse-reflector-updater'})
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise UpdateError(f'The download is larger than {limit // 1048576} MB.')
    return data


def installed_version():
    try:
        text = VERSION.read_text(encoding='ascii').strip()
    except (OSError, UnicodeDecodeError):
        return ''
    return text if parse_version(text) else ''


def latest_release():
    """The newest complete release, or None. A release still being uploaded lacks its files."""
    best = None
    releases = json.loads(fetch(f'{API}/repos/{REPO}/releases?per_page=30', limit=4 * 1024 * 1024))
    for item in releases if isinstance(releases, list) else []:
        tag, version = item.get('tag_name'), parse_version(item.get('tag_name'))
        files = {a.get('name'): a.get('browser_download_url') for a in item.get('assets') or [] if a.get('state') == 'uploaded'}
        bundle, sums = files.get(f'wyse-reflector-{tag}.tar.gz'), files.get('SHA256SUMS')
        if item.get('draft') or not version or not bundle or not sums:
            continue
        if best is None or version > best[0]:
            best = version, {'tag': tag, 'bundle': bundle, 'sums': sums, 'url': str(item.get('html_url') or ''),
                             'notes': str(item.get('body') or '')[:4000]}
    return best[1] if best else None


def check():
    result = {'installed': installed_version(), 'latest': '', 'url': '', 'notes': '', 'update': False, 'error': ''}
    try:
        release = latest_release()
    except Exception as error:      # network, GitHub, bad JSON
        return {**result, 'error': f'Could not reach GitHub: {error}'}
    if not release:
        return {**result, 'error': 'No releases published yet.'}
    current = parse_version(result['installed'])
    return {**result, 'latest': release['tag'], 'url': release['url'], 'notes': release['notes'],
            'update': current is None or parse_version(release['tag']) > current}


def download(release, dest):
    """Fetch, check and unpack a release; returns the folder with upgrade.sh."""
    name = f"wyse-reflector-{release['tag']}.tar.gz"
    sums = dict(reversed(line.split(maxsplit=1)) for line in fetch(release['sums'], 65536).decode('ascii').splitlines()
                if len(line.split(maxsplit=1)) == 2)
    sums = {k.lstrip('*').strip(): v for k, v in sums.items()}
    data = fetch(release['bundle'])
    if sums.get(name) != hashlib.sha256(data).hexdigest():
        raise UpdateError('The download does not match its published checksum. Nothing was changed.')
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as archive:
        archive.extractall(dest, filter='data')
    folder = Path(dest) / 'wyse-reflector'
    if not (folder / 'upgrade.sh').is_file():
        raise UpdateError('The download is not a Wyse Reflector release.')
    return folder


def _existing():
    return [p for pattern in FILES for p in sorted(ROOT.glob(pattern))]


def backup(stamp):
    BACKUPS.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = BACKUPS / f'software-{stamp}.tgz'
    with tarfile.open(path, 'w:gz') as archive:
        for item in _existing():
            archive.add(item, arcname=str(item.relative_to(ROOT)))
    path.chmod(0o600)
    for old in sorted(BACKUPS.glob('software-*.tgz'))[:-KEEP_BACKUPS]:
        old.unlink()
    return path


def running(run=subprocess.run):
    return [unit for unit in SERVICES if run(['systemctl', 'is-active', '--quiet', unit], check=False).returncode == 0]


def healthy(units, run=subprocess.run, tries=40):
    """Whether these services run and the web page answers, given a little time."""
    for _ in range(tries):
        try:
            if fetch(f'http://127.0.0.1:{WEB_PORT}/healthz', 64, 3) == b'ok' and set(units) <= set(running(run)):
                return True
        except (OSError, UpdateError):
            pass
        time.sleep(0.5)
    return False


def restore(path, units, run=subprocess.run):
    """Put a backup back and start the services that ran before. Returns whether all is well."""
    with tempfile.TemporaryDirectory(dir=WORK, prefix='wyse-reflector-') as temp:
        with tarfile.open(path, 'r:gz') as archive:
            archive.extractall(temp, filter='tar')
        for item in sorted(Path(temp).rglob('*')):
            target = ROOT / item.relative_to(temp)
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            # A running program cannot be overwritten, only replaced.
            fresh = target.with_name(target.name + '.new')
            shutil.copy2(item, fresh)
            os.replace(fresh, target)
    run(['systemctl', 'daemon-reload'], check=False)
    # A service that crashed too often has to be forgiven before anything can start it.
    for unit in SERVICES:
        run(['systemctl', 'reset-failed', unit], check=False)
    # The failed release may have rewritten the generated files its own way.
    refreshed = run(['python3', '-I', '-c', f'import sys; sys.path.insert(0, "{LIB}"); import reflectorconf; reflectorconf.refresh()'], check=False)
    for unit in units:
        run(['systemctl', 'reset-failed', unit], check=False)
        run(['systemctl', 'restart', unit], check=False)
    return healthy(units, run) and refreshed.returncode == 0


def _log(text):
    try:
        with open(LOG, 'a', encoding='utf-8') as handle:
            handle.write(text)
    except OSError:
        pass


def install(progress=print, run=subprocess.run):
    LOCK.parent.mkdir(parents=True, exist_ok=True)
    with open(LOCK, 'w') as lock:
        try:
            if fcntl:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise UpdateError('Another update is already running.') from None
        progress('Checking for updates…')
        try:
            release = latest_release()
        except Exception as error:
            raise UpdateError(f'Could not reach GitHub: {error}') from None
        current = installed_version()
        if not release:
            raise UpdateError('No releases published yet.')
        if current and parse_version(release['tag']) <= parse_version(current):
            return 'Everything is up to date.'
        tag = release['tag']
        WORK.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=WORK, prefix='wyse-reflector-') as temp:
            progress(f'Downloading {tag}…')
            try:
                folder = download(release, temp)
            except UpdateError:
                raise
            except Exception as error:
                raise UpdateError(f'Downloading {tag} failed: {error}') from None
            progress('Backing up the current version…')
            saved, units = backup(time.strftime('%Y%m%d-%H%M%S')), running(run)
            progress(f'Installing {tag}…')
            _log(f"\n=== {time.strftime('%Y-%m-%d %H:%M:%S')} {tag} (was {current or 'unknown'})\n")
            try:
                done = run(['sh', 'upgrade.sh'], cwd=folder, capture_output=True, text=True, timeout=INSTALL_TIMEOUT, check=False)
                output, code = (done.stdout or '') + (done.stderr or ''), done.returncode
            except subprocess.TimeoutExpired:
                output, code = 'timed out', -1
            _log(output)
            if code:
                progress('That did not work; putting the previous version back…')
                well = restore(saved, units, run)
                tail = '\n'.join(output.strip().splitlines()[-8:])
                state = 'the previous version was put back' if well else 'the previous version was put back, but not everything started. Restart the device'
                raise UpdateError(f'Installing {tag} failed; {state}. Details are in {LOG}.\n{tail}')
        return f'Installed {tag}.'

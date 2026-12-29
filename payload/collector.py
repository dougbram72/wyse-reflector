#!/usr/bin/env python3
"""Follows the reflectors' journals and writes /run/wyse-reflector-status/status.json.

Kept apart from the web server so that only this small program can read the system journal.
"""
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
import sys

sys.path[:0] = ['/usr/local/lib/wyse-reflector', str(Path(__file__).resolve().parent)]
import reflectorconf as conf  # noqa: E402

STATUS = Path(os.environ.get('WYSE_REFLECTOR_STATUS', '/run/wyse-reflector-status/status.json'))
HISTORY_FILE = Path(os.environ.get('WYSE_REFLECTOR_HISTORY', '/var/lib/wyse-reflector-collector/calls.json'))
TUNNEL_STATE = Path(os.environ.get('WYSE_REFLECTOR_TUNNEL', '/run/wyse-reflector/tunnel.json'))
SERVICES = Path(os.environ.get('WYSE_REFLECTOR_CGROUPS', '/sys/fs/cgroup/system.slice'))
HISTORY = 100
REPLAY = 4000               # journal lines read at start, enough for the last list of links
REFCHECK = 'RFCKRD0'        # DVRef's checker; it links for a moment, as conf.PROBE_NAME does
MAX_CALL = 600              # a call without an end after this long is over

PREFIX = re.compile(r'^[A-Z]: \d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+ ?')
LINK_ROW = re.compile(r'^    (.{1,10}?)\s*: (\S+) \d+/\d+$')
LINK_EVENT = re.compile(r'^(Adding|Removing) (.{1,10}?)\s*\(([^()\s]+)\)')
CALL = re.compile(r'^Transmission from (.+?)\s* at (.+?)\s* to (TG )?(\d+)$')
# The names are padded to 10 characters, but journald drops the padding at the end of a line.
YSF_CALL = re.compile(r'^Received data from (.{10}) to (.{10}) at (.{1,10})$')
UNKNOWN = '?' * 10          # YSF: the caller or target was not in the first packet
MODE_OF = {unit: mode for mode, unit in conf.UNITS.items()}


def clean(text, size=16):
    return ''.join(c for c in str(text) if c.isprintable() and c != '\ufffd').strip()[:size]


class Reflector:
    def __init__(self):
        self.linked = {}        # address -> (callsign, since)
        self.active = None
        self.refcheck = 0.0
        self.listing = None     # rows of a "Currently linked" list being read


class Tracker:
    """Who is linked and who is talking, from the reflectors' own log lines."""

    def __init__(self, calls=()):
        self.lock = threading.Lock()
        self.modes = {m: Reflector() for m in conf.MODES}
        self.calls = [c for c in calls if isinstance(c, dict) and c.get('mode') in conf.MODES][:HISTORY]
        self.changed = True

    def line(self, mode, when, message):
        with self.lock:
            self._line(mode, self.modes[mode], when, PREFIX.sub('', message))

    def _line(self, mode, r, when, text):
        if r.listing is not None:
            row = LINK_ROW.match(text)
            if row:
                r.listing[row[2]] = clean(row[1])
                # The list replaces what we had, so links logged before our first line are found too.
                self._links(r, r.listing, when)
                return
            r.listing = None
        if text.startswith('Currently linked repeaters'):
            r.listing = {}
        elif text.startswith('No repeaters'):
            self._links(r, {}, when)
        elif text.startswith(('Starting ', 'YSFReflector-')):
            self._links(r, {}, when)
            self._end(mode, r, when, 'lost')
        elif event := LINK_EVENT.match(text):
            action, callsign, address = event[1], clean(event[2]), event[3]
            if callsign == REFCHECK and action == 'Adding':
                r.refcheck = when
            if action == 'Removing':
                r.linked.pop(address, None)
            elif callsign not in (REFCHECK, conf.PROBE_NAME):
                r.linked[address] = (callsign, when)
        elif mode == 'ysf' and (call := YSF_CALL.match(text)):
            self._start(mode, r, when, call[1], call[3], clean(call[2]))
        elif mode != 'ysf' and (call := CALL.match(text)):
            self._start(mode, r, when, call[1], call[2], ('TG ' if call[3] else 'ID ') + call[4])
        elif text == 'Received end of transmission':
            self._end(mode, r, when, 'end')
        elif text == 'Network watchdog has expired':
            self._end(mode, r, when, 'lost')
        else:
            return
        self.changed = True

    def _links(self, r, rows, when):
        r.linked = {a: (c, r.linked[a][1] if a in r.linked else when)
                    for a, c in rows.items() if c not in (REFCHECK, conf.PROBE_NAME)}
        self.changed = True

    def _start(self, mode, r, when, source, node, target):
        if r.active and r.active['node'] == clean(node) and UNKNOWN in (r.active['station'], r.active['target']):
            # The same call, logged again now that a later packet has named the caller.
            r.active.update(station=clean(source), target=target)
            return
        if r.active:
            self._end(mode, r, when, 'lost')
        r.active = {'mode': mode, 'station': clean(source) or '?', 'node': clean(node), 'target': target, 'started': when}

    def _end(self, mode, r, when, result):
        if not r.active:
            return
        call, r.active = r.active, None
        # Restarting this program reads the journal again; keep each call once.
        if any(c['mode'] == mode and c.get('started') == call['started'] for c in self.calls):
            return
        self.calls.insert(0, {**call, 'seconds': round(max(0.0, when - call['started']), 1), 'result': result})
        self.calls.sort(key=lambda c: c.get('started') or 0, reverse=True)
        del self.calls[HISTORY:]

    def expire(self, now):
        with self.lock:
            for mode, r in self.modes.items():
                if r.active and now - r.active['started'] > MAX_CALL:
                    self._end(mode, r, r.active['started'] + MAX_CALL, 'lost')

    def snapshot(self, units, now):
        with self.lock:
            modes = {}
            for mode, r in self.modes.items():
                running = units.get(mode) == 'active'
                modes[mode] = {'unit': units.get(mode, 'unknown'), 'refcheck': r.refcheck,
                               'active': r.active if running else None,
                               'linked': [{'callsign': c, 'address': a, 'since': s} for a, (c, s) in
                                          sorted(r.linked.items(), key=lambda i: (i[1][0], i[0]))] if running else []}
            return {'updated': now, 'modes': modes, 'calls': list(self.calls)}


def journal_message(row):
    """MESSAGE as text; journald gives a list of bytes when a line is not valid UTF-8."""
    value = row.get('MESSAGE')
    if isinstance(value, list):
        return bytes(value).decode('utf-8', 'replace')
    return value if isinstance(value, str) else ''


def follow(tracker, state):
    command = ['journalctl', '-b', '-f', '-o', 'json', '-n', str(REPLAY)]
    for unit in MODE_OF:
        command += ['-u', unit]
    while True:
        try:
            with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
                state['journal'] = True
                for raw in process.stdout:
                    try:
                        row = json.loads(raw)
                        mode = MODE_OF.get(row.get('_SYSTEMD_UNIT'))
                        if mode:
                            tracker.line(mode, int(row['__REALTIME_TIMESTAMP']) / 1e6, journal_message(row))
                    except (KeyError, TypeError, ValueError):
                        continue
        except OSError as error:
            logging.error('Cannot follow the journal: %s', error)
        state['journal'] = False
        time.sleep(5)


def unit_states():
    """Which reflectors have a running process. Read from the services' control groups, because
    systemd does not always answer an unprivileged program."""
    states = {}
    for unit, mode in MODE_OF.items():
        try:
            running = 'populated 1' in (SERVICES / unit / 'cgroup.events').read_text(encoding='ascii')
        except OSError:
            running = False
        states[mode] = 'active' if running else 'inactive'
    return states


def read_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return default


def write_json(path, value):
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix='.new-')
    with os.fdopen(fd, 'w', encoding='utf-8') as handle:
        json.dump(value, handle)
    os.chmod(temp, 0o644)
    os.replace(temp, path)


def main():
    logging.basicConfig(level=logging.INFO)
    saved = read_json(HISTORY_FILE, [])
    tracker = Tracker(saved if isinstance(saved, list) else [])
    state = {'journal': False}
    threading.Thread(target=follow, args=(tracker, state), daemon=True).start()
    units, checked, written, stored = {}, 0.0, 0.0, None
    while True:
        now = time.time()
        if not 0 <= now - checked < 5:
            units, checked = unit_states(), now
        tracker.expire(now)
        if tracker.changed or not 0 <= now - written < 5:
            tracker.changed = False
            snapshot = tracker.snapshot(units, now)
            snapshot['journal'] = state['journal']
            snapshot['tunnel'] = read_json(TUNNEL_STATE, None)
            write_json(STATUS, snapshot)
            written = now
            if snapshot['calls'] != stored:
                stored = snapshot['calls']
                try:
                    write_json(HISTORY_FILE, stored)
                except OSError as error:
                    logging.warning('Cannot save the call history: %s', error)
        time.sleep(1)


if __name__ == '__main__':
    main()

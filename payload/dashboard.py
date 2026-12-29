#!/usr/bin/env python3
"""The Wyse Reflector's web page: setup wizard, dashboard and settings.

Port 8080 is for the local network. Port 8081 serves only the read-only dashboard, and only when
"public status page" is on. This program is unprivileged: every change is a request to
wyse-reflector-apply, which checks it again.
"""
import argparse
import base64
import hashlib
import hmac
import html
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

HERE = Path(__file__).resolve().parent
sys.path[:0] = ['/usr/local/lib/wyse-reflector', str(HERE)]
import reflectorconf as conf  # noqa: E402
import reflectorupdate  # noqa: E402

RUN = Path(os.environ.get('WYSE_REFLECTOR_RUN', '/run/wyse-reflector'))
REQUESTS, RESULTS = RUN / 'requests', RUN / 'results'
STATUS = Path(os.environ.get('WYSE_REFLECTOR_STATUS', '/run/wyse-reflector-status/status.json'))
PASSWORD_FILE = conf.CONFIG / 'web-password'
FONT_FILE = HERE / 'Doto-subset.woff'
SESSION_SECONDS = 8 * 3600
MAX_FORM = 1024 * 1024
STALE = 45
NODES_SHOWN = 200
COOKIE = 'wrsession'
LABELS, MODES = conf.LABELS, conf.MODES
# DVRef's page for each kind of reflector; signing in and adding one happens there.
DVREF = {'p25': 'https://dvref.com/p25/new/', 'ysf': 'https://dvref.com/ysf/', 'nxdn': 'https://dvref.com/nxdn/'}


def esc(value):
    return html.escape(str(value))


# -- what is happening now -------------------------------------------------------------------

def read_status():
    try:
        data = json.loads(STATUS.read_text(encoding='utf-8'))
        if isinstance(data, dict) and isinstance(data.get('modes'), dict):
            return data
    except (OSError, ValueError):
        pass
    return None


def read_text(path):
    try:
        return Path(path).read_text(encoding='utf-8').strip()
    except OSError:
        return ''


class System:
    """CPU, memory, disk and temperature of this device."""
    lock = threading.Lock()
    previous, percent = None, None

    @classmethod
    def cpu(cls):
        try:
            fields = list(map(int, read_text('/proc/stat').splitlines()[0].split()[1:9]))
        except (ValueError, IndexError):
            return None
        idle, total = fields[3] + fields[4], sum(fields)
        with cls.lock:
            if cls.previous and total - cls.previous[1] >= 50:
                cls.percent = 100 * (1 - (idle - cls.previous[0]) / (total - cls.previous[1]))
            if not cls.previous or total - cls.previous[1] >= 50:
                cls.previous = idle, total
            return cls.percent

    @staticmethod
    def temperature():
        values = []
        for device in Path('/sys/class/hwmon').glob('hwmon*'):
            if read_text(device / 'name') in ('coretemp', 'k10temp', 'cpu_thermal'):
                values += [read_text(p) for p in device.glob('temp*_input')]
        values = [int(v) / 1000 for v in values if v.isdigit()]
        return max(values) if values else None

    @classmethod
    def read(cls):
        memory = {k: int(v.split()[0]) for k, _, v in (line.partition(':') for line in read_text('/proc/meminfo').splitlines()) if v.split()}
        disk = shutil.disk_usage('/')
        total = memory.get('MemTotal', 0) / 1024
        return {'cpu': cls.cpu(), 'temp': cls.temperature(), 'ram': total - memory.get('MemAvailable', 0) / 1024, 'ram_total': total,
                'disk': disk.used / 2**30, 'disk_total': disk.total / 2**30,
                'uptime': float((read_text('/proc/uptime') or '0').split()[0])}


REACHED = threading.local()     # .address: where the browser of the current request reached us


def lan_address():
    """This device's address on the local network. Asking the system which address it uses would
    give the tunnel's when 44Net is on."""
    address = getattr(REACHED, 'address', '')
    return address if address and ipaddress.ip_address(address).is_private else ''


def public_address(settings):
    if settings['access'] == '44net':
        return settings['public_host'] or settings['tunnel_address']
    return settings['public_host'] if settings['access'] == 'forward' else ''


def where(address, requester=''):
    host = address.rpartition(':')[0]
    if requester and host == requester:
        return 'you'
    try:
        return 'local' if ipaddress.ip_address(host).is_private else 'internet'
    except ValueError:
        return ''


WHERE = {'you': 'You', 'local': 'Local network', 'internet': 'Internet'}


def is_running(status, mode):
    """True, False, or None when the collector has not said."""
    unit = status['modes'].get(mode, {}).get('unit', 'unknown')
    return None if unit == 'unknown' else unit == 'active'


def nodes_feed(settings, status, requester):
    """Linked nodes for other dashboards, such as a Wyse hotspot's. Never gives addresses."""
    return {'updated': status['updated'], 'reflectors': [
        {'mode': LABELS[m], 'name': settings[f'{m}_name'], 'running': is_running(status, m),
         'nodes': [{'callsign': n['callsign'], 'where': where(n['address'], requester)}
                   for n in status['modes'].get(m, {}).get('linked', [])]}
        for m in conf.enabled(settings)]}


# -- look ------------------------------------------------------------------------------------

CSS = '''@font-face{font-family:Doto;src:url(/doto.woff) format("woff");font-weight:900;font-display:swap}
:root{color-scheme:dark;--bg:#0f1013;--panel:#1b1d21;--line:#32363d;--edge:#59606b;--text:#eceef1;--sub:#a4abb5;--amber:#ffb347;--amber2:#d9933a;--blue:#7db8ff;--violet:#c9a6ff;--good:#6fdca2;--bad:#ff9d8f;--lcd:Doto,ui-monospace,Consolas,monospace;--mono:ui-monospace,Consolas,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.45 system-ui,sans-serif}h1,h2,h3,p{margin:0}a{color:var(--amber)}a:hover{color:#ffd28d}small{font-size:12px;color:var(--sub)}[hidden]{display:none!important}
:focus-visible{outline:2px solid var(--amber);outline-offset:2px}
.nav{background:#17191d;border-bottom:1px solid var(--line)}.nav>div{max-width:1240px;margin:auto;padding:8px 20px;display:flex;flex-wrap:wrap;align-items:center;gap:4px 14px}.brand{font:900 25px/1 var(--lcd);color:var(--amber);white-space:nowrap;padding:8px 0}
.nav nav{display:flex;flex-wrap:wrap;gap:4px}.nav nav a{color:var(--text);text-decoration:none;padding:11px 14px;border-radius:6px}.nav nav a:hover{background:#24272d}.nav nav a[aria-current]{background:#31353c}.nav .right{margin-left:auto;display:flex;align-items:center;gap:16px;font-size:13px}.nav .right a,.nav .right button{color:var(--text)}
#live-status{display:flex;align-items:center;gap:7px}.led{width:8px;height:8px;border-radius:50%;background:var(--bad)}.led.on{background:#4fd08a}
main{max-width:1240px;margin:auto;padding:18px 20px 28px}.dash{display:grid;grid-template-columns:minmax(0,1fr) 340px;gap:16px;align-items:start}.col,#live-top,#live-side{display:flex;flex-direction:column;gap:16px;min-width:0}#live-bottom{min-width:0}
.hidden{position:absolute;width:1px;height:1px;overflow:hidden;clip-path:inset(50%)}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:18px;min-width:0}.panel h2{font-size:17px;margin-bottom:12px}
.lcd{background:#1c1204;border:7px solid #2b2e34;border-radius:12px;box-shadow:inset 0 0 40px rgba(255,150,30,.14);color:var(--amber);padding:20px 24px;display:flex;flex-direction:column;gap:16px}.lcdtop{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px 20px}.info{font:14px var(--mono);color:var(--amber2);overflow-wrap:anywhere}
.lamps{display:flex;gap:8px}.lamp{font:700 14px/1 var(--mono);padding:5px 10px;border:1px solid #9b6a29;border-radius:3px;color:var(--amber2)}.lamp.on{background:var(--amber);border-color:var(--amber);color:#1c1204}
.title{font:900 clamp(34px,9vw,64px)/1.05 var(--lcd);overflow-wrap:anywhere}.count{font:900 26px/1.1 var(--lcd)}
.gauges{display:flex;flex-wrap:wrap;gap:14px 26px;border-top:1px solid #5c3f14;padding-top:14px;font:14px var(--mono)}.gauge{flex:1 1 130px;min-width:0}.gauge>div:first-child{display:flex;justify-content:space-between}.gauge span,.gauge small{color:var(--amber2)}.gauge strong{font-weight:400}.gauge.temp strong,.gauge.temp span{display:block;line-height:1.5}.meter{height:5px;background:#46300f;margin:6px 0 4px}.meter i{display:block;height:5px;background:var(--amber)}
.head{display:flex;justify-content:space-between;align-items:baseline;gap:12px}.head span{font-size:14px;color:var(--sub)}.live .head span{color:var(--amber);font-weight:700}.steps{display:flex;flex-wrap:wrap;gap:14px}.steps+.steps{margin-top:18px}.step{flex:1 1 150px;min-width:0;border-top:3px solid var(--edge);padding-top:12px;overflow-wrap:anywhere}.live .step{border-color:var(--amber)}.step small{display:block;min-height:1.45em}.step strong{display:block;font-size:20px;line-height:1.3}
.table{overflow:auto;max-height:520px}table{width:100%;min-width:560px;border-collapse:separate;border-spacing:0;text-align:left;font-size:14px;font-variant-numeric:tabular-nums;white-space:nowrap}thead th{position:sticky;top:0;background:var(--panel);color:var(--sub);font-size:13px;font-weight:600;padding:8px 10px;border-bottom:1px solid var(--edge)}tbody th,tbody td{padding:9px 10px;border-bottom:1px solid #2b2f35}tbody tr:last-child>*{border-bottom:0}td small,th small{display:block;font-weight:400}.empty{color:var(--sub)}
.mode{font-weight:700}.mode.p25{color:var(--blue)}.mode.ysf{color:var(--amber)}.mode.nxdn{color:var(--violet)}
.service{display:flex;justify-content:space-between;gap:12px;padding:9px 0;border-bottom:1px solid #2b2f35;font-size:14px}.service:last-child{border:0;padding-bottom:0}.service strong{text-align:right;overflow-wrap:anywhere;min-width:0}.service>span:first-child{flex:none;max-width:60%}.good{color:var(--good);font-weight:700}.muted{color:var(--sub)}.failed{color:var(--bad);font-weight:700}
.nodes+.nodes{margin-top:16px}.nodes h3{font-size:14px;font-weight:600;overflow-wrap:anywhere}.nodes .head span{font-size:13px;white-space:nowrap}
footer{color:var(--sub);text-align:center;font-size:13px;padding:0 20px 24px}
label{display:block;margin:0 0 14px;color:var(--sub);font-size:13px}label small{display:block;margin-top:4px}input,select,textarea{display:block;width:100%;min-height:44px;margin-top:5px;padding:9px 12px;background:#111316;color:var(--text);border:1px solid var(--edge);border-radius:6px;font:inherit;font-size:15px}textarea{font:13px var(--mono)}input::placeholder{color:#8f97a2;opacity:1}
.check{display:flex;gap:10px;align-items:flex-start}.check input{flex:none;width:18px;min-height:0;height:18px;margin:2px 0 0;accent-color:var(--amber)}.check span{color:var(--text);font-size:14px}.bad input,.bad select,.bad textarea{border-color:var(--bad)}.error,label small.error{color:var(--bad)}
.banner{background:#12301f;border:1px solid #2f6b4a;border-radius:8px;padding:12px 16px}.banner.error{background:#3a1b16;border-color:#7b3d33;color:#ffd0c8}.banner.note{background:#3a2908;border-color:#7a5a1c;color:#ffd28d}.banner a{color:inherit}
button,.button{display:inline-flex;align-items:center;min-height:44px;background:var(--amber);color:#231500;border:1px solid transparent;border-radius:6px;padding:0 18px;font:700 15px system-ui,sans-serif;cursor:pointer;text-decoration:none}button:hover,.button:hover{background:#ffc573;color:#231500}button.secondary,.button.secondary{background:transparent;color:var(--text);border-color:var(--edge);font-weight:400}button.secondary:hover,.button.secondary:hover{background:#2a2d33}button.link{min-height:0;background:none;border:0;padding:0;font-weight:400;font-size:13px;text-decoration:underline}
.settings{display:flex;flex-direction:column;gap:16px}.settings h1{font-size:26px}form.stack{display:flex;flex-direction:column;gap:16px}.sub{font-weight:400;font-size:16px;color:var(--sub)}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px}.actions{display:flex;align-items:center;gap:12px 16px;flex-wrap:wrap}.actions .hint{flex:1 1 260px}.hint{color:var(--sub);font-size:13px}.panel>p{margin-bottom:12px}.narrow{max-width:520px;width:100%}.wide{max-width:820px;width:100%}.cols{display:grid;grid-template-columns:1fr 1fr;gap:0 14px}details{margin:6px 0 12px}summary{cursor:pointer;color:var(--amber);margin-bottom:12px}
.track{display:flex;flex-wrap:wrap;gap:6px 22px;list-style:none;margin:0;padding:0;color:var(--sub)}.track li[aria-current]{color:var(--amber);font-weight:700}ol.plain{margin:0 0 12px;padding-left:20px}ol.plain li{margin-bottom:6px}
pre,code{background:#0b0c0e;border-radius:4px;padding:2px 6px}.notes{white-space:pre-wrap;font-size:12px;max-height:240px;overflow:auto;padding:10px 12px}
@media(max-width:900px){.dash{display:flex;flex-direction:column;align-items:stretch}.col{display:contents}#live-side{display:contents}#live-top{order:1}.nodespanel{order:2}#live-bottom{order:3}#live-side>.panel:not(.nodespanel){order:4}}
@media(max-width:700px){.nav>div,main{padding-left:12px;padding-right:12px}.nav nav a{padding:11px 10px}.lcd{padding:16px}.grid,.cols{grid-template-columns:minmax(0,1fr)}}'''

# Used by every page: files are read here and put in a text box, so nothing needs a file upload.
SCRIPT = '''const $=s=>document.querySelector(s);
document.querySelectorAll("input[type=file]").forEach(f=>f.addEventListener("change",async()=>{
 const t=$("[name="+f.dataset.into+"]");if(f.files[0])t.value=await f.files[0].text()}));
document.querySelectorAll("[data-mode]").forEach(c=>{const show=()=>{$("#fields-"+c.dataset.mode).hidden=!c.checked};
 c.addEventListener("change",show);show()});
const access=document.querySelectorAll("[name=access]");
const pick=()=>{const v=(document.querySelector("[name=access]:checked")||{}).value;
 document.querySelectorAll("[data-access]").forEach(e=>e.hidden=!e.dataset.access.split(" ").includes(v))};
access.forEach(a=>a.addEventListener("change",pick));if(access.length)pick();
const w=$("#wait");if(w){const t0=Date.now(),s=$("#state"),d=$("#detail");(async function poll(){
 try{const r=await fetch("/result?id="+w.dataset.id,{cache:"no-store"});
 if(r.status===403){s.textContent="The page restarted";d.textContent="Sign in again to see the result.";$("#next").hidden=false;return}
 if(r.status===200){const j=await r.json();d.textContent=j.message;if(!j.running){s.textContent=j.ok?w.dataset.done:w.dataset.fail;
 $(j.ok?"#next":"#back").hidden=false;return}}}catch(e){}
 if(Date.now()-t0>w.dataset.limit*1000){s.textContent="No answer yet";d.textContent="On the device, as root, run: journalctl -u wyse-reflector-apply";$("#back").hidden=false;return}
 setTimeout(poll,1000)})()}
const regions=["live-status","live-top","live-bottom","live-side"];
if($("#live-top")){(function next(){setTimeout(async()=>{try{const r=await fetch("/status",{cache:"no-store"});if(!r.ok)throw 0;
 const t=document.createElement("div");t.innerHTML=await r.text();for(const id of regions){const n=t.querySelector("#"+id),o=document.getElementById(id);
 if(!n||n.innerHTML===o.innerHTML)continue;const s=o.querySelector(".table"),x=s?s.scrollLeft:0,y=s?s.scrollTop:0;o.innerHTML=n.innerHTML;
 const m=o.querySelector(".table");if(m){m.scrollLeft=x;m.scrollTop=y}}}
 catch(e){$("#live-status").innerHTML='<span class="led"></span>No answer from the reflector'}next()},3000)})()}'''


def shell(title, body, nonce):
    return ('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>{esc(title)}</title><style>{CSS}</style></head><body>{body}<script nonce="{nonce}">{SCRIPT}</script></body></html>')


def nav(current, csrf='', live='', public=False, setup=False):
    links = ''
    if not public and not setup:
        links = '<nav aria-label="Main">' + ''.join(
            f'<a href="{url}"{" aria-current=page" if key == current else ""}>{text}</a>' for key, url, text in
            (('dashboard', '/', 'Dashboard'), ('settings', '/config', 'Settings'), ('register', '/register', 'DVRef'),
             ('maintain', '/maintain', 'Backup &amp; updates'))) + '</nav>'
    sign = (f'<form method="post" action="/logout"><input type="hidden" name="csrf" value="{esc(csrf)}"><button class="link">Sign out</button></form>'
            if csrf else '')
    live = f'<div id="live-status">{live}</div>' if live else ''
    return f'<header class="nav"><div><div class="brand">WYSE REFLECTOR</div>{links}<div class="right">{live}{sign}</div></div></header>'


def row(name, value):
    return f'<div class="service"><span>{esc(name)}</span>{value}</div>'


def step(label, value, detail=''):
    return f'<div class="step"><small>{esc(label)}</small><strong>{esc(value)}</strong><small>{esc(detail)}</small></div>'


def tag(mode):
    return f'<b class="mode {mode}">{LABELS[mode]}</b>'


def clock(stamp, form='%H:%M:%S'):
    return time.strftime(form, time.localtime(stamp))


# -- dashboard -------------------------------------------------------------------------------

STATES = {True: ('Running', 'good'), False: ('Not running', 'failed'), None: ('Unknown', 'muted')}


def tunnel_state(status, now):
    if 'tunnel' not in status:
        return 'Unknown', 'muted'
    seen = (status.get('tunnel') or {}).get('handshake') or 0
    if seen and now - seen < 240:
        return 'Connected', 'good'
    return 'Not connected', 'failed'


def number_text(settings, mode):
    value = conf.number(settings, mode)
    return (f'YSF {value}' if value else 'No number yet') if mode == 'ysf' else f'TG {value}'


def lcd(settings, status, system):
    modes = conf.enabled(settings)
    count = sum(len(status['modes'].get(m, {}).get('linked', [])) for m in modes)
    linked = f'{count} {"NODE" if count == 1 else "NODES"} LINKED' if status['modes'] else 'WAITING FOR DATA'
    lamps = ''.join(f'<span class="lamp{" on" if status["modes"].get(m, {}).get("active") else ""}">{LABELS[m]}</span>' for m in modes)

    def gauge(label, value, detail, percent):
        width = max(0, min(100, percent or 0))
        return (f'<div class="gauge"><div><span>{label}</span><strong>{value}</strong></div><div class="meter"><i style="width:{width:.0f}%"></i></div>'
                f'<small>{detail}</small></div>')

    gauges = ''
    if system:
        s, days = system, int(system['uptime'] // 86400)
        ram, disk = (100 * s[k] / (s[k + '_total'] or 1) for k in ('ram', 'disk'))
        heat = f"{s['temp']:.0f} °C" if s['temp'] is not None else 'No temperature'
        up = (f'{days}d ' if days else '') + time.strftime('%Hh %Mm', time.gmtime(s['uptime'] % 86400))
        gauges = ('<div class="gauges">' + gauge('CPU', f"{s['cpu']:.0f}%" if s['cpu'] is not None else '—', 'processor', s['cpu'])
                  + gauge('RAM', f'{ram:.0f}%', f"{s['ram']:.0f} / {s['ram_total']:.0f} MB", ram)
                  + gauge('DISK', f'{disk:.0f}%', f"{s['disk']:.1f} / {s['disk_total']:.1f} GB", disk)
                  + f'<div class="gauge temp"><strong>{heat}</strong><span>up {up}</span></div></div>')
    info = ' · '.join([settings['callsign']] + [number_text(settings, m) if m == 'ysf' else f'{LABELS[m]} {number_text(settings, m)}' for m in modes])
    return (f'<section class="lcd" aria-label="Reflector"><div class="lcdtop"><span class="info">{esc(info)}</span><span class="lamps">{lamps}</span></div>'
            f'<div class="title">{esc(settings["title"])}</div><div class="count">{linked}</div>{gauges}</section>')


def on_air(settings, status, now):
    modes = conf.enabled(settings)
    active = [status['modes'][m]['active'] for m in modes if status['modes'].get(m, {}).get('active')]
    if active:
        rows = ''.join('<div class="steps">' + step('Caller', c['station']) + step('Through node', c['node'])
                       + step(LABELS[c['mode']], settings[c['mode'] + '_name'], c['target']) + '</div>' for c in active)
        state = f'{max(0, int(now - max(c["started"] for c in active)))} s'
    else:
        rows, state = '<div class="steps">', 'Quiet' if status['modes'] else 'Unknown'
        for m in modes:
            running = is_running(status, m)
            rows += step(LABELS[m], settings[f'{m}_name'], number_text(settings, m) if running else STATES[running][0])
        rows += '</div>'
    return f'<section class="panel air{" live" if active else ""}"><div class="head"><h2>On Air</h2><span>{state}</span></div>{rows}</section>'


def history(status):
    rows = ''
    for c in status.get('calls', []):
        lost = '<small>signal lost</small>' if c.get('result') == 'lost' else ''
        rows += (f'<tr><th scope="row">{esc(c["station"])}</th><td>{tag(c["mode"])}</td><td>{esc(c["target"])}</td><td>{esc(c["node"])}</td>'
                 f'<td>{esc(c["seconds"])} s{lost}</td><td>{clock(c["started"])}<small>{clock(c["started"], "%b %d")}</small></td></tr>')
    rows = rows or '<tr><td colspan="6" class="empty">' + ('Nobody has talked yet.' if status['modes'] else 'Waiting for data.') + '</td></tr>'
    heads = ''.join(f'<th scope="col">{h}</th>' for h in ('Station', 'Mode', 'Target', 'Node', 'Duration', 'Time'))
    return ('<section class="panel"><h2>Recent Activity</h2><div class="table" tabindex="0" role="region" aria-label="Recent activity">'
            f'<table><thead><tr>{heads}</tr></thead><tbody>{rows}</tbody></table></div></section>')


def side(settings, status, requester, public, now):
    groups = ''
    for g, m in zip(nodes_feed(settings, status, requester)['reflectors'], conf.enabled(settings)):
        rows = ''.join(row(n['callsign'], f'<small>{WHERE.get(n["where"], "")}</small>') for n in g['nodes'][:NODES_SHOWN])
        more = f'<p class="hint">and {len(g["nodes"]) - NODES_SHOWN} more</p>' if len(g['nodes']) > NODES_SHOWN else ''
        state = f'{len(g["nodes"])} linked' if g['running'] else STATES[g['running']][0]
        groups += f'<div class="nodes"><div class="head"><h3>{tag(m)} {esc(g["name"])}</h3><span>{state}</span></div>{rows}{more}</div>'
    body = f'<section class="panel nodespanel"><h2>Connected Nodes</h2>{groups}</section>'
    host = public_address(settings)
    connect = ''.join(row(LABELS[m], f'<strong>{esc((host + " port ") if host else "UDP ")}{esc(settings[m + "_port"])}</strong>') for m in conf.enabled(settings))
    if public:
        return body + f'<section class="panel"><h2>How to connect</h2>{connect}</section>'
    services = ''
    for m in conf.enabled(settings):
        words, color = STATES[is_running(status, m)]
        services += row(f'{LABELS[m]} reflector', f'<span class="{color}">{words}</span>')
    if settings['access'] == '44net':
        words, color = tunnel_state(status, now)
        services += row('44Net tunnel', f'<span class="{color}">{words}</span>')
    details = connect + row('This page', f'<strong>{esc(lan_address() or "this device")}:{conf.WEB_PORT}</strong>')
    details += row('Version', f'<strong>{esc(conf.installed_version() or "unknown")}</strong>')
    return body + f'<section class="panel"><h2>Services</h2>{services}</section><section class="panel"><h2>Details</h2>{details}</section>'


def dashboard_parts(settings, requester='', public=False):
    now, status = time.time(), read_status()
    fresh = bool(status) and now - status['updated'] < STALE and status.get('journal') is not False
    status = status if status and now - status['updated'] < STALE else {'updated': 0, 'modes': {}, 'calls': []}
    return {'live-status': f'<span class="led{" on" if fresh else ""}"></span>{"Live" if fresh else "Waiting for data"}',
            'live-top': lcd(settings, status, None if public else System.read()) + on_air(settings, status, now),
            'live-bottom': history(status), 'live-side': side(settings, status, requester, public, now)}


def dashboard_page(settings, nonce, requester='', csrf='', public=False):
    p = dashboard_parts(settings, requester, public)
    return shell(settings['title'], nav('dashboard', csrf, p['live-status'], public) +
                 f'<main class="dash"><h1 class="hidden">{esc(settings["title"])} dashboard</h1><div class="col"><div id="live-top">{p["live-top"]}</div>'
                 f'<div id="live-bottom">{p["live-bottom"]}</div></div><div class="col"><div id="live-side">{p["live-side"]}</div></div></main>'
                 '<footer>Updates every 3 seconds</footer>', nonce)


# -- forms -----------------------------------------------------------------------------------

class Form:
    """Fields for the wizard and the settings page, with their values and errors."""

    def __init__(self, values, errors=None):
        self.values, self.errors = values, errors or {}

    def error(self, name):
        return f'<small class="error">{esc(self.errors[name])}</small>' if name in self.errors else ''

    def text(self, name, label, hint='', **attrs):
        extra = ''.join(f' {k.replace("_", "-")}="{esc(v)}"' for k, v in attrs.items())
        hint = f'<small>{hint}</small>' if hint else ''
        return (f'<label class="{"bad" if name in self.errors else ""}">{label}<input name="{name}" value="{esc(self.values.get(name, ""))}"{extra}>'
                f'{hint}{self.error(name)}</label>')

    def check(self, name, label, hint='', attrs=''):
        hint = f'<small>{hint}</small>' if hint else ''
        return (f'<label class="check"><input type="checkbox" name="{name}" value="on"{" checked" if self.values.get(name) else ""}{attrs}>'
                f'<span>{label}{hint}{self.error(name)}</span></label>')

    def radio(self, name, value, label, hint):
        return (f'<label class="check"><input type="radio" name="{name}" value="{value}"{" checked" if self.values.get(name) == value else ""}>'
                f'<span>{label}<small>{hint}</small></span></label>')

    def station(self):
        return ('<section class="panel"><h2>About this reflector</h2>'
                + self.text('callsign', 'Your callsign', 'The operator’s amateur callsign', maxlength=8, autocapitalize='characters', autocomplete='off')
                + self.text('title', 'Title', 'Shown at the top of the dashboard. Blank uses your callsign.', maxlength=24) + '</section>')

    def reflectors(self):
        def port(mode):
            return (f'<details{" open" if mode + "_port" in self.errors else ""}><summary>Advanced</summary>'
                    + self.text(f'{mode}_port', 'UDP port', f'Usually {conf.DEFAULTS[mode + "_port"]}', inputmode='numeric') + '</details>')

        def box(mode, about, fields):
            return (f'<section class="panel"><h2>{LABELS[mode]}</h2>' + self.check(f'{mode}_enabled', f'Run a {LABELS[mode]} reflector', about, f' data-mode="{mode}"')
                    + f'<div id="fields-{mode}">{fields}{port(mode)}</div></section>')

        tg = 'A number from 11 to 65534 that nobody else uses. Check the <a href="https://dvref.com/{0}/" target="_blank" rel="noopener noreferrer">DVRef list</a> first.'
        return (f'<p class="banner error">{esc(self.errors["modes"])}</p>' if 'modes' in self.errors else '') + '<div class="grid">' + (
            box('ysf', 'Yaesu System Fusion (C4FM)',
                self.text('ysf_name', 'Room name', 'Up to 16 characters, for example US-My Club', maxlength=16)
                + self.text('ysf_desc', 'Description', 'Up to 14 characters. Blank uses your callsign.', maxlength=14)
                + self.text('ysf_id', 'YSF number', 'Its 5-digit number in the DVRef list. Leave blank until you have one.', maxlength=5, inputmode='numeric'))
            + box('p25', 'APCO Project 25', self.text('p25_name', 'Name', 'Up to 16 characters', maxlength=16)
                  + self.text('p25_tg', 'Talkgroup', tg.format('p25'), maxlength=5, inputmode='numeric'))
            + box('nxdn', 'Icom and Kenwood digital', self.text('nxdn_name', 'Name', 'Up to 16 characters', maxlength=16)
                  + self.text('nxdn_tg', 'Talkgroup', tg.format('nxdn'), maxlength=5, inputmode='numeric'))) + '</div>'

    def internet(self, address=''):
        have = (f'<p class="banner">A tunnel is set up: <strong>{esc(address)}</strong>. Leave the box below empty to keep it.</p>' if address else '')
        return ('<section class="panel"><h2>How stations reach it</h2>'
                + self.radio('access', 'local', 'Local network only', 'For testing, or for hotspots in the same building.')
                + self.radio('access', '44net', '44Net tunnel', 'A free public address for licensed amateurs, from ARDC. Works behind any home router, with nothing to change on it.')
                + self.radio('access', 'forward', 'Port forwarding', 'You open UDP ports on your router. Needs a public address from your internet provider.')
                + self.error('access') + '</section>'
                '<section class="panel" data-access="44net"><h2>44Net tunnel</h2>' + have +
                '<ol class="plain"><li>Create an account at <a href="https://portal.ampr.org" target="_blank" rel="noopener noreferrer">portal.ampr.org</a> and have your callsign verified.</li>'
                '<li>Sign in at <a href="https://connect.44net.cloud" target="_blank" rel="noopener noreferrer">connect.44net.cloud</a> and create a tunnel for a single device.</li>'
                '<li>Download its WireGuard configuration and choose that file here.</li></ol>'
                '<label>WireGuard file<input type="file" data-into="tunnel_text" accept=".conf,.txt,text/plain"></label>'
                f'<label class="{"bad" if "tunnel_text" in self.errors else ""}">Or paste its contents'
                f'<textarea name="tunnel_text" rows="7" spellcheck="false" autocomplete="off" placeholder="[Interface]">{esc(self.values.get("tunnel_text", ""))}</textarea>{self.error("tunnel_text")}</label>'
                '<p class="hint">Only the reflector ports are opened to the tunnel. This settings page cannot be reached through it.</p></section>'
                '<section class="panel" data-access="44net forward"><h2>Public address</h2>'
                + self.text('public_host', 'Internet name or address', 'Port forwarding: required, for example reflector.example.org. 44Net: optional, if you have a DNS name for your 44Net address.',
                            maxlength=253, autocomplete='off', spellcheck='false')
                + self.check('public_page', 'Public status page', f'Lets anyone see the dashboard (never the settings) on TCP port {conf.PUBLIC_PORT}. '
                             'With port forwarding, forward that port too.') + '</section>')


def hidden(name, value):
    return f'<input type="hidden" name="{name}" value="{esc(value)}">'


STEPS = (('start', 'Start'), ('reflectors', 'Reflectors'), ('internet', 'Internet'), ('review', 'Check and finish'))


def wizard(step_name, body, nonce, csrf=''):
    track = ''.join(f'<li{" aria-current=step" if key == step_name else ""}>{n}. {text}</li>' for n, (key, text) in enumerate(STEPS, 1))
    return shell('Set up Wyse Reflector', nav('setup', csrf, setup=True) +
                 f'<main class="settings"><h1>Set up your reflector</h1><ol class="track">{track}</ol>{body}</main>', nonce)


def password_fields():
    return ('<label>New password<input type="password" name="password" minlength="8" required autocomplete="new-password"><small>8 or more characters</small></label>'
            '<label>Repeat it<input type="password" name="repeat" minlength="8" required autocomplete="new-password"></label>')


def wizard_password(nonce, message=''):
    note = f'<p class="error">{esc(message)}</p>' if message else ''
    return wizard('start', '<section class="panel narrow"><h2>Choose a password</h2><p>It protects this device’s settings. '
                  'The dashboard stays open to your local network.</p>' + note +
                  f'<form method="post" action="/setup/password">{password_fields()}<button>Continue</button></form></section>', nonce)


def restore_form(csrf, message='', confirm=False):
    note = f'<p class="banner error">{esc(message)}</p>' if message else ''
    sure = ('<label class="check"><input type="checkbox" name="sure" value="on" required><span>Replace all current settings with the ones in this file</span></label>'
            if confirm else '')
    return (f'{note}<form method="post" action="/restore">{hidden("csrf", csrf)}'
            '<label>Backup file<input type="file" data-into="file" accept=".json,application/json"></label>'
            '<details><summary>Paste it instead</summary><label>Contents of the backup file<textarea name="file" rows="5" spellcheck="false"></textarea></label></details>'
            '<label>Backup password<input type="password" name="passphrase" autocomplete="off"><small>Leave blank if you did not set one</small></label>'
            f'{sure}<button class="{"secondary" if confirm else ""}">Restore this backup</button></form>')


def wizard_start(csrf, nonce, message=''):
    return wizard('start', '<div class="grid"><section class="panel"><h2>New reflector</h2><p>Answer a few questions to set up YSF, P25 or NXDN.</p>'
                  '<a class="button" href="/setup?step=reflectors">Set up a new reflector</a></section>'
                  '<section class="panel"><h2>Restore a backup</h2><p>Replacing a device? Load its backup file and everything comes back, including the 44Net tunnel. '
                  'Make sure the old device is off: two devices cannot share one tunnel.</p>' + restore_form(csrf, message) + '</section></div>', nonce, csrf)


def wizard_step(step_name, form, csrf, nonce, address=''):
    if step_name == 'reflectors':
        body, back = form.station() + form.reflectors(), 'start'
    else:
        body, back = form.internet(address), 'reflectors'
    return wizard(step_name, f'<form class="stack" method="post" action="/setup?step={step_name}">{hidden("csrf", csrf)}{body}'
                  f'<div class="actions"><button>Continue</button><a class="button secondary" href="/setup?step={back}">Back</a></div></form>', nonce, csrf)


ACCESS_TEXT = {'local': 'Local network only', '44net': '44Net tunnel', 'forward': 'Port forwarding'}


def wizard_review(settings, csrf, nonce, message=''):
    rows = row('Callsign', f'<strong>{esc(settings["callsign"])}</strong>') + row('Title', f'<strong>{esc(settings["title"])}</strong>')
    for m in conf.enabled(settings):
        rows += row(LABELS[m], f'<strong>{esc(settings[m + "_name"])} · {esc(number_text(settings, m))} · UDP {esc(settings[m + "_port"])}</strong>')
    rows += row('Reached by', f'<strong>{ACCESS_TEXT[settings["access"]]}</strong>')
    if public_address(settings):
        rows += row('Public address', f'<strong>{esc(public_address(settings))}</strong>')
    rows += row('Public status page', f'<strong>{"On" if settings["public_page"] else "Off"}</strong>')
    note = f'<p class="banner error">{esc(message)}</p>' if message else ''
    return wizard('review', note + f'<section class="panel wide"><h2>Ready to start</h2>{rows}</section>{forward_note(settings)}'
                  f'<form method="post" action="/setup?step=review">{hidden("csrf", csrf)}<div class="actions"><button>Start the reflector</button>'
                  '<a class="button secondary" href="/setup?step=internet">Back</a></div></form>', nonce, csrf)


def forward_note(settings):
    if settings['access'] != 'forward':
        return ''
    ports = ', '.join(f'UDP {settings[m + "_port"]} ({LABELS[m]})' for m in conf.enabled(settings))
    if settings['public_page']:
        ports += f', TCP {conf.PUBLIC_PORT} (status page)'
    return (f'<p class="banner note wide">On your router, forward {ports} to {esc(lan_address() or "this device")}. Do not forward port {conf.WEB_PORT}. '
            'Reserve this device’s address in the router so it does not change.</p>')


def page_top(current, csrf, title):
    return nav(current, csrf) + f'<main class="settings"><h1>{title}</h1>'


def login_page(nonce, message='', next_url='/config'):
    note = f'<p class="error">{esc(message)}</p>' if message else ''
    return shell('Sign in', page_top('settings', '', 'Sign in') + '<section class="panel narrow">' + note +
                 f'<form method="post" action="/login">{hidden("next", next_url)}<label>Password<input type="password" name="password" autofocus required '
                 'autocomplete="current-password"></label><button>Sign in</button></form>'
                 '<p class="hint" style="margin:14px 0 0">Forgotten it? On the device, as root, run <code>wyse-reflector password</code>.</p></section></main>', nonce)


def settings_page(form, csrf, nonce, address='', message=''):
    note = '<p class="banner error">Nothing was changed. Correct the marked fields and save again.</p>' if form.errors else ''
    if message:
        note = f'<p class="banner error">{esc(message)}</p>'
    return shell('Settings', page_top('settings', csrf, 'Settings') + note +
                 f'<form class="stack" method="post" action="/config">{hidden("csrf", csrf)}{form.station()}{form.reflectors()}{form.internet(address)}'
                 '<section class="panel"><h2>Block list</h2><p class="hint">One callsign or ID per line. <code>N0CALL</code> also blocks N0CALL-ND and N0CALL/P; '
                 '<code>N0*</code> blocks everything that starts with N0. Text after # is a note. On P25 and NXDN, block a person by radio ID; a callsign there '
                 'blocks the hotspot or repeater. Takes effect within a minute.</p>'
                 f'<label><span class="hidden">Block list</span><textarea name="blocklist" rows="6" spellcheck="false">{esc(form.values.get("blocklist", ""))}</textarea>{form.error("blocklist")}</label></section>'
                 '<div class="actions"><button>Save settings</button><span class="hint">Only the reflectors you changed restart; their stations reconnect by themselves.</span></div></form>'
                 f'<section class="panel narrow"><h2>Settings password</h2><form method="post" action="/password">{hidden("csrf", csrf)}{password_fields()}'
                 '<button class="secondary">Change password</button></form></section></main>', nonce)


def wait_page(request_id, csrf, nonce, heading, done, fail, next_link, back_link, limit=180, setup=False):
    return shell(heading, nav('', csrf, setup=setup) + f'<main class="settings"><section class="panel narrow" id="wait" data-id="{request_id}" data-done="{esc(done)}" '
                 f'data-fail="{esc(fail)}" data-limit="{limit}"><h2 id="state" role="status">{esc(heading)}</h2><p id="detail">This takes a few seconds.</p>'
                 f'<p id="next" hidden><a class="button" href="{next_link[0]}">{esc(next_link[1])}</a></p>'
                 f'<p id="back" hidden><a class="button secondary" href="{back_link[0]}">{esc(back_link[1])}</a></p></section></main>', nonce)


def register_page(settings, csrf, nonce):
    """What DVRef asks for, whether each reflector answers, and whether its checker got through."""
    modes, host, status = conf.enabled(settings), public_address(settings), read_status() or {'modes': {}}
    with ThreadPoolExecutor(3) as pool:
        answers = dict(zip(modes, pool.map(lambda m: conf.probe(settings, m, timeout=0.7, tries=2), modes)))
    body = ('<p>DVRef keeps the lists that Pi-Star, WPSD and other hotspots use to find reflectors. You add your reflector on its website, with your own account.</p>')
    if not host:
        body += '<p class="banner note">This reflector is on your local network only, so DVRef cannot list it yet. Choose 44Net or port forwarding in <a href="/config">Settings</a> first.</p>'
    page = f'http://{host}:{conf.PUBLIC_PORT}/' if host and settings['public_page'] else ''
    for m in modes:
        rows = ''.join(row(k, f'<strong>{esc(v)}</strong>') for k, v in (
            ('YSF number' if m == 'ysf' else 'Talkgroup', conf.number(settings, m) or 'None yet'), ('Name', settings[f'{m}_name']),
            *((('Description', settings['ysf_desc'] or settings['callsign']),) if m == 'ysf' else ()),
            ('Host', host or '—'), ('Port', settings[f'{m}_port']), ('Sponsor', settings['callsign']), ('Dashboard URL', page or 'Leave blank')))
        rows += row('Answers on this device', '<span class="good">Yes</span>' if answers[m] else '<span class="failed">No</span>')
        if m != 'ysf':
            seen = status['modes'].get(m, {}).get('refcheck') or 0
            rows += row('DVRef’s checker got through', f'<span class="good">{clock(seen, "%b %d %H:%M")}</span>' if seen else '<span class="muted">Not seen yet</span>')
        body += (f'<section class="panel wide"><h2>{tag(m)} {esc(settings[m + "_name"])}</h2>{rows}'
                 f'<p style="margin:14px 0 0"><a class="button" href="{DVREF[m]}" target="_blank" rel="noopener noreferrer">Open DVRef for {LABELS[m]} ↗</a></p></section>')
    tip = (f'<p class="hint">“Answers on this device” does not prove the internet can reach it. DVRef tests that when you register: '
           'error 408 there means its checker got no answer. The <a href="https://refcheck.radio/operators/" target="_blank" rel="noopener noreferrer">checker’s guide</a> lists the usual causes. '
           'If DVRef gives your YSF reflector a number, enter it in <a href="/config">Settings</a>.</p>')
    return shell('Register with DVRef', page_top('register', csrf, 'Register with DVRef') + body + tip + '</main>', nonce)


class UpdateCheck:
    result, checked = None, 0.0


def maintain_page(csrf, nonce, message=''):
    note = f'<p class="banner error">{esc(message)}</p>' if message else ''
    found, state, install = UpdateCheck.result, '', ''
    if found:
        if found['error']:
            state = f'<p class="error">{esc(found["error"])}</p>'
        elif found['update']:
            link = f' <a href="{esc(found["url"])}" target="_blank" rel="noopener noreferrer">Release page ↗</a>' if found['url'].startswith('https://github.com/') else ''
            state = f'<p><strong>{esc(found["latest"])} is available.</strong>{link}</p><details><summary>What’s new</summary><pre class="notes">{esc(found["notes"])}</pre></details>'
            install = '<button name="action" value="install">Install update</button>'
        else:
            state = f'<p class="good">Up to date (checked {clock(UpdateCheck.checked, "%H:%M")}).</p>'
    last = result('update')
    if last and last.get('ok') is not None:
        state += f'<p class="{"hint" if last["ok"] else "error"}">Last update: {esc(last["message"])}</p>'
    return shell('Backup and updates', page_top('maintain', csrf, 'Backup and updates') + note + '<div class="grid">'
                 '<section class="panel"><h2>Save a backup</h2><p>One file with every setting, the block list and the 44Net tunnel. If this device fails, install '
                 'Wyse Reflector on another one and restore the file.</p>'
                 f'<form method="post" action="/backup">{hidden("csrf", csrf)}<label>Backup password<input type="password" name="passphrase" autocomplete="new-password">'
                 '<small>Recommended: the file holds your 44Net private key. It cannot be opened without this password, so keep a note of it.</small></label>'
                 '<label>Repeat it<input type="password" name="repeat" autocomplete="new-password"></label><button>Download backup</button></form></section>'
                 '<section class="panel"><h2>Restore a backup</h2>' + restore_form(csrf, confirm=True) + '</section></div>'
                 f'<section class="panel"><h2>Software updates</h2><p>Installed: <strong>{esc(conf.installed_version() or "unknown version")}</strong></p>{state}'
                 f'<form method="post" action="/update">{hidden("csrf", csrf)}<div class="actions">{install}<button name="action" value="check" class="secondary">Check for updates</button>'
                 '<span class="hint">Settings are kept. If an update fails, the previous version is put back.</span></div></form></section></main>', nonce)


# -- requests to the root helper, sign-in ----------------------------------------------------

class Busy(Exception):
    pass


def submit(kind, **values):
    """Hand a request to wyse-reflector-apply; returns its id."""
    request_id = secrets.token_hex(8)
    fd, temp = tempfile.mkstemp(dir=REQUESTS, prefix='.new-')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            json.dump({'id': request_id, 'kind': kind, **values}, handle)
        os.link(temp, REQUESTS / 'request.json')    # Fails if another request is waiting.
    except FileExistsError:
        raise Busy from None
    finally:
        Path(temp).unlink(missing_ok=True)
    return request_id


def result(request_id):
    if not re.fullmatch(r'[0-9a-f]{16}|update', request_id):
        return None
    try:
        return json.loads((RESULTS / f'{request_id}.json').read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None


def wait_for(request_id, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        found = result(request_id)
        if found and found.get('ok') is not None:
            return found
        time.sleep(0.1)
    return {'ok': False, 'message': 'The device did not answer in time. Try again.'}


class Sessions:
    """Sign-ins, in memory; restarting this program signs everyone out."""

    def __init__(self):
        self.lock = threading.Lock()
        self.tokens, self.failures = {}, {}

    @staticmethod
    def password_hash():
        return read_text(PASSWORD_FILE)

    def check(self, client, password):
        """(problem, the password hash this sign-in was checked against)"""
        now = time.monotonic()
        with self.lock:
            count, last = self.failures.get(client, (0, 0))
            if count >= 5 and now - last < 60:
                return 'Too many attempts. Wait a minute and try again.', ''
            self.failures = {k: v for k, v in self.failures.items() if now - v[1] < 3600}
            self.failures[client] = count + 1, now
        try:
            stored = self.password_hash()
            _, rounds, salt, digest = stored.split('$')
            ok = hmac.compare_digest(hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), base64.b64decode(salt), int(rounds)), base64.b64decode(digest))
        except ValueError:
            ok = False
        if not ok:
            time.sleep(1)
            return 'Incorrect password.', ''
        with self.lock:
            self.failures.pop(client, None)
        return '', stored

    def create(self, checked):
        """A session that lasts while the password is still the one that was checked."""
        token, now = secrets.token_urlsafe(32), time.monotonic()
        with self.lock:
            self.tokens = {k: v for k, v in self.tokens.items() if v['expires'] > now}
            self.tokens[token] = {'csrf': secrets.token_urlsafe(24), 'expires': now + SESSION_SECONDS, 'draft': None,
                                  'password': checked}
        return token

    def get(self, token):
        with self.lock:
            session = self.tokens.get(token)
            # A new password, also one set from the shell, ends the sign-ins made with the old one.
            good = session and session['expires'] > time.monotonic() and session['password'] == self.password_hash()
            return session if good else None

    def end(self, token=None):
        with self.lock:
            self.tokens.clear() if token is None else self.tokens.pop(token, None)


SESSIONS = Sessions()
RETURN_TO = ('/config', '/register', '/maintain')


def local_name(host):
    """Whether a Host header names this device the way a local browser would. A web site that points
    its own name here (DNS rebinding) must not reach the settings."""
    name = host.rsplit(':', 1)[0] if re.search(r':\d+$', host) else host
    name = name.strip('[]').rstrip('.').lower()
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return '.' not in name or name.endswith(('.local', '.lan', '.home', '.internal', '.home.arpa', '.localdomain'))


class Handler(BaseHTTPRequestHandler):
    public = False
    timeout = 15
    server_version, sys_version = 'WyseReflector', ''

    # -- plumbing

    def setup(self):
        super().setup()
        REACHED.address = self.connection.getsockname()[0]

    def send(self, body, mime='text/html; charset=utf-8', code=200, headers=()):
        raw = body if isinstance(body, bytes) else body.encode('utf-8')
        self.send_response(code)
        fixed = {'Content-Type': mime, 'Content-Length': str(len(raw)), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff',
                 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'same-origin',
                 'Content-Security-Policy': f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{self.nonce}'; connect-src 'self'; "
                                            "font-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}
        for name, value in {**fixed, **dict(headers)}.items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(raw)

    def go(self, location, headers=()):
        self.send(b'', code=303, headers=[('Location', location), *headers])

    def token(self):
        for part in self.headers.get('Cookie', '').split(';'):
            name, _, value = part.strip().partition('=')
            if name == COOKIE:
                return value
        return ''

    def sign_in(self, location, checked):
        token = SESSIONS.create(checked)
        self.go(location, [('Set-Cookie', f'{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}')])

    def read_form(self):
        try:
            length = int(self.headers.get('Content-Length', ''))
        except ValueError:
            return None
        if not 0 <= length <= MAX_FORM:
            return None
        try:
            return {k: v[-1] for k, v in parse_qs(self.rfile.read(length).decode('utf-8'), keep_blank_values=True, max_num_fields=100).items()}
        except ValueError:
            return None

    def log_message(self, *args):
        pass

    def allowed(self):
        """Settings pages: only from the local network and under a local name."""
        client = ipaddress.ip_address(self.client_address[0])
        return (client.is_private or client.is_loopback or client.is_link_local) and local_name(self.headers.get('Host', ''))

    # -- pages

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.nonce = secrets.token_urlsafe(16)
        path, _, query = self.path.partition('?')
        query = {k: v[-1] for k, v in parse_qs(query).items()}
        settings = conf.load()
        if self.public and not (settings['public_page'] and settings['configured'] and settings['access'] != 'local'):
            self.send_error(404)
        elif path == '/doto.woff':
            try:
                self.send(FONT_FILE.read_bytes(), 'font/woff', headers=[('Cache-Control', 'public, max-age=604800')])
            except OSError:
                self.send_error(404)
        elif path == '/healthz' and not self.public:
            self.send('ok', 'text/plain')
        elif path in ('/', '/status', '/nodes.json') and settings['configured']:
            self.live(path, settings)
        elif self.public:
            self.send_error(404)
        elif not self.allowed():
            self.send_error(403, 'Open this page from the local network, using the device address')
        elif path == '/':
            self.go('/setup')
        elif not SESSIONS.password_hash():
            self.send(wizard_password(self.nonce)) if path == '/setup' else self.go('/setup')
        else:
            session = SESSIONS.get(self.token())
            if path == '/result':
                found = result(query.get('id', '')) if session else None
                self.send(json.dumps(found), 'application/json', 200 if found else 202) if session else self.send_error(403)
            elif path not in ('/setup', *RETURN_TO):
                self.send_error(404)
            elif not session:
                self.send(login_page(self.nonce, next_url=path))
            elif path == '/setup':
                self.setup_page(settings, session, query.get('step', 'start'))
            elif not settings['configured']:
                self.go('/setup')
            elif path == '/config':
                self.send(settings_page(Form(conf.form_values(settings)), session['csrf'], self.nonce, settings['tunnel_address']))
            elif path == '/register':
                self.send(register_page(settings, session['csrf'], self.nonce))
            else:
                self.send(maintain_page(session['csrf'], self.nonce))

    def live(self, path, settings):
        client = self.client_address[0]
        if path == '/nodes.json':
            status = read_status()
            if not status or time.time() - status['updated'] > STALE or status.get('journal') is False:
                self.send_error(503)
            else:
                self.send(json.dumps(nodes_feed(settings, status, client)), 'application/json')
        elif path == '/status':
            self.send(''.join(f'<div id="{k}">{v}</div>' for k, v in dashboard_parts(settings, client, self.public).items()))
        else:
            session = None if self.public else SESSIONS.get(self.token())
            self.send(dashboard_page(settings, self.nonce, client, session['csrf'] if session else '', self.public))

    def setup_page(self, settings, session, step_name):
        if settings['configured']:
            self.go('/config')
            return
        draft, csrf = session['draft'] or conf.form_values(settings), session['csrf']
        if step_name in ('reflectors', 'internet'):
            self.send(wizard_step(step_name, Form(draft), csrf, self.nonce))
        elif step_name == 'review' and session['draft']:
            values, errors = self.check(draft)
            if errors:
                self.go('/setup?step=' + ('internet' if set(errors) & INTERNET_FIELDS else 'reflectors'))
            else:
                self.send(wizard_review(values, csrf, self.nonce))
        else:
            self.send(wizard_start(csrf, self.nonce))

    @staticmethod
    def check(form, settings=None):
        """validate(), with the pasted tunnel read first so that its address can be shown."""
        tunnel, problem = None, ''
        if form.get('tunnel_text', '').strip() and form.get('access') == '44net':
            try:
                tunnel = conf.parse_tunnel(form['tunnel_text'])
            except conf.ConfigError as error:
                problem = str(error)
        values, errors = conf.validate(form, bool(tunnel) or bool(settings and settings['tunnel_address']))
        if problem:
            errors['tunnel_text'] = problem
        if values['access'] == '44net':
            values['tunnel_address'] = conf.tunnel_address(tunnel) if tunnel else settings['tunnel_address'] if settings else ''
        return values, errors

    # -- changes

    def do_POST(self):
        self.nonce = secrets.token_urlsafe(16)
        path, _, query = self.path.partition('?')
        origin = self.headers.get('Origin') or self.headers.get('Referer') or ''
        if self.public or not self.allowed() or (origin and urlsplit(origin).netloc != self.headers.get('Host')):
            self.send_error(403)
            return
        form = self.read_form()
        if form is None:
            self.send_error(400)
            return
        try:
            self.change(path, parse_qs(query).get('step', [''])[0], form)
        except Busy:
            self.send_error(503, 'Another change is being made. Go back and try again in a moment')
        except OSError as error:
            logging.error('Request failed: %s', error)
            self.send_error(500)

    def change(self, path, step_name, form):
        if path == '/setup/password':
            self.first_password(form)
            return
        if path == '/login':
            next_url = form.get('next') if form.get('next') in RETURN_TO + ('/setup',) else '/config'
            problem, checked = SESSIONS.check(self.client_address[0], form.get('password', ''))
            self.send(login_page(self.nonce, problem, next_url), code=403) if problem else self.sign_in(next_url, checked)
            return
        session = SESSIONS.get(self.token())
        if not session or not hmac.compare_digest(form.get('csrf', '').encode(), session['csrf'].encode()):
            self.go('/config')
            return
        csrf, settings = session['csrf'], conf.load()
        if path == '/logout':
            SESSIONS.end(self.token())
            self.go('/', [('Set-Cookie', f'{COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0')])
        elif path == '/setup' and not settings['configured']:
            self.setup_change(step_name, form, session)
        elif path == '/config' and settings['configured']:
            values, errors = self.check(form, settings)
            if errors:
                self.send(settings_page(Form(form, errors), csrf, self.nonce, settings['tunnel_address']), code=400)
                return
            request_id = self.submit_settings(form)
            self.send(wait_page(request_id, csrf, self.nonce, 'Saving settings…', 'Settings saved', 'Settings not saved', ('/', 'Dashboard'), ('/config', 'Back to settings')))
        elif path == '/password':
            problem, _ = self.new_password(form)
            if problem:
                self.send(settings_page(Form(conf.form_values(settings)), csrf, self.nonce, settings['tunnel_address'], problem), code=400)
            else:
                SESSIONS.end()      # Everyone signs in again with the new password.
                self.go('/config')
        elif path == '/backup':
            self.backup(form, csrf)
        elif path == '/restore':
            self.restore(form, csrf, settings)
        elif path == '/update':
            if form.get('action') == 'install':
                self.send(wait_page(submit('update'), csrf, self.nonce, 'Updating…', 'Update finished', 'Update failed', ('/maintain', 'Continue'), ('/maintain', 'Back'), 1200))
            else:
                UpdateCheck.result, UpdateCheck.checked = reflectorupdate.check(), time.time()
                self.go('/maintain')
        else:
            self.send_error(404)

    @staticmethod
    def submit_settings(form):
        return submit('settings', form={k: form.get(k, '') for k in conf.FIELDS},
                      tunnel_text=form.get('tunnel_text', '') if form.get('access') == '44net' else '')

    @staticmethod
    def new_password(form, first=False):
        """Save a password; returns what went wrong, or nothing."""
        password = form.get('password', '')
        if len(password) < 8:
            return 'Use 8 or more characters.', ''
        if password != form.get('repeat'):
            return 'The passwords do not match.', ''
        made = conf.hash_password(password)
        answer = wait_for(submit('password', hash=made, first=first))
        return ('', made) if answer['ok'] else (answer['message'], '')

    def first_password(self, form):
        if SESSIONS.password_hash():
            self.go('/setup')
            return
        problem, made = self.new_password(form, first=True)
        self.send(wizard_password(self.nonce, problem), code=400) if problem else self.sign_in('/setup', made)

    def setup_change(self, step_name, form, session):
        csrf = session['csrf']
        if step_name in ('reflectors', 'internet'):
            mine = INTERNET_FIELDS if step_name == 'internet' else set(conf.FIELDS) - INTERNET_FIELDS - {'blocklist'}
            draft = {**(session['draft'] or conf.form_values(conf.load())), **{k: form.get(k, '') for k in mine}}
            session['draft'] = draft
            errors = {k: v for k, v in self.check(draft)[1].items() if (k in INTERNET_FIELDS) == (step_name == 'internet')}
            if errors:
                self.send(wizard_step(step_name, Form(draft, errors), csrf, self.nonce), code=400)
            else:
                self.go('/setup?step=' + ('internet' if step_name == 'reflectors' else 'review'))
        elif step_name == 'review' and session['draft']:
            values, errors = self.check(session['draft'])
            if errors:
                self.go('/setup?step=review')
                return
            request_id = self.submit_settings(session['draft'])
            after = ('/', 'Open the dashboard') if values['access'] == 'local' else ('/register', 'Next: register with DVRef')
            self.send(wait_page(request_id, csrf, self.nonce, 'Starting your reflector…', 'Your reflector is running', 'It did not start', after,
                                ('/setup?step=review', 'Back'), setup=True))
        else:
            self.go('/setup')

    def backup(self, form, csrf):
        if form.get('passphrase', '') != form.get('repeat', ''):
            self.send(maintain_page(csrf, self.nonce, 'The backup passwords do not match.'), code=400)
            return
        request_id = submit('backup', passphrase=form.get('passphrase', ''))
        answer, path = wait_for(request_id), REQUESTS / f'{request_id}.backup'
        try:
            data = path.read_bytes() if answer['ok'] else b''
        finally:
            path.unlink(missing_ok=True)
        if not data:
            self.send(maintain_page(csrf, self.nonce, answer['message']), code=500)
            return
        name = f'wyse-reflector-{conf.load()["callsign"].lower()}-{time.strftime("%Y-%m-%d")}.json'
        self.send(data, 'application/json', headers=[('Content-Disposition', f'attachment; filename="{name}"')])

    def restore(self, form, csrf, settings):
        """Check the file here first, so a wrong password is reported on the same page."""
        ready, problem = settings['configured'], ''
        if ready and form.get('sure') != 'on':
            problem = 'Tick the box to replace the current settings.'
        elif not form.get('file', '').strip():
            problem = 'Choose a backup file first.'
        else:
            try:
                conf.read_backup(form['file'], form.get('passphrase', ''))
            except conf.ConfigError as error:
                problem = str(error)
        if problem:
            self.send(maintain_page(csrf, self.nonce, problem) if ready else wizard_start(csrf, self.nonce, problem), code=400)
            return
        request_id = submit('restore', file=form['file'], passphrase=form.get('passphrase', ''))
        self.send(wait_page(request_id, csrf, self.nonce, 'Restoring…', 'Your reflector is back', 'Not restored', ('/', 'Open the dashboard'),
                            ('/maintain' if ready else '/setup', 'Back'), setup=not ready))


INTERNET_FIELDS = {'access', 'public_host', 'public_page', 'tunnel_text'}


class PublicHandler(Handler):
    public = True


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, handler, most):
        super().__init__(address, handler)
        self.slots = threading.BoundedSemaphore(most)

    def process_request(self, request, client_address):
        if self.slots.acquire(blocking=False):
            super().process_request(request, client_address)
        else:
            self.shutdown_request(request)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        logging.debug('Connection from %s ended early', client_address, exc_info=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--bind', default='0.0.0.0')
    parser.add_argument('--port', type=int, default=conf.WEB_PORT)
    parser.add_argument('--public-port', type=int, default=conf.PUBLIC_PORT)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO)
    public = Server((args.bind, args.public_port), PublicHandler, 24)
    threading.Thread(target=public.serve_forever, daemon=True).start()
    with Server((args.bind, args.port), Handler, 48) as server:
        logging.info('Listening on port %d', args.port)
        server.serve_forever()


if __name__ == '__main__':
    main()

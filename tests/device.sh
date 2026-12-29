#!/bin/bash
# Run a release on a real Debian 13 system (a container with systemd), with a real WireGuard
# tunnel to this machine. Needs Docker and root: sudo tests/device.sh build/dist/wyse-reflector
set -Eeuo pipefail
here=$(cd "$(dirname "$0")" && pwd)
release=$(realpath "$1")
temp=$(mktemp -d)
name=wyse-reflector-test
ok() { echo "ok   $*"; }
fail() { echo "FAIL $*"; docker exec $name journalctl -b --no-pager -n 150 || true; exit 1; }
trap 'docker rm -f $name $name-new >/dev/null 2>&1 || true; ip link del wgtest 2>/dev/null || true' EXIT
trap 'fail "line $LINENO"' ERR

modprobe wireguard
# The empty machine-id says this is no first boot, which would turn on services an installed Debian has off.
docker build -q -t $name - <<'DOCKER'
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv procps iproute2 python3 \
    python3-cryptography wireguard-tools nftables ca-certificates && : > /etc/machine-id
CMD ["/sbin/init"]
DOCKER
start() {
    docker run -d --name "$1" --privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock $name >/dev/null
    docker cp -q "$release" "$1":/root/release
    for _ in $(seq 30); do docker exec "$1" systemctl list-units >/dev/null 2>&1 && break; sleep 1; done
    docker exec "$1" sh /root/release/upgrade.sh >"$temp/install.log" 2>&1 || { cat "$temp/install.log"; fail install; }
}
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
probe() { python3 - "$here" "$@" <<'PY'
import sys
sys.path.insert(0, sys.argv[1] + '/../payload')
import reflectorconf as conf
settings = {'p25_port': 41000, 'ysf_port': 42000, 'nxdn_port': 41400, 'nxdn_tg': '12346'}
sys.exit(not all(conf.probe(settings, m, sys.argv[2]) for m in conf.MODES))
PY
}
has() {  # has TEXT COMMAND...: its whole output is read first, as stopping early would fail the command
    local text=$1 output code=0
    shift
    output=$("$@" 2>&1) || code=$?
    if [ $code != 0 ] || [[ $output != *"$text"* ]]; then fail "no \"$text\" (exit $code) from $*: ${output:0:1500}"; fi
}
open_tcp() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }

start $name
python3 "$here/e2e.py" setup "$(address $name)" "$temp/backup.json"
docker exec $name wyse-reflector status

# Nothing private is readable by the page's account, and it cannot write the settings.
as_web() { docker exec -u wrweb $name "$@" >/dev/null 2>&1; }
as_web cat /etc/wyse-reflector/settings.json || fail "the web page's account cannot read the settings"
if as_web touch /etc/wyse-reflector/x || as_web touch /etc/wyse-reflector/settings.json; then fail "it can write the settings"; fi
ok "the web page's account can read the settings but not write them"
# A planted link must not be followed by the root helper.
docker exec -u wrweb $name ln -s /etc/shadow /run/wyse-reflector/requests/request.json
sleep 2
docker exec $name sh -c '! test -L /run/wyse-reflector/requests/request.json'
ok "a planted link is refused"

# A tunnel to this machine, which plays the 44Net endpoint and the internet behind it.
gateway=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.Gateway}}{{end}}' $name)
ours=$(wg genkey) theirs=$(wg genkey)
ip link add wgtest type wireguard
wg set wgtest listen-port 44008 private-key <(echo "$ours") peer "$(echo "$theirs" | wg pubkey)" allowed-ips 44.128.0.10/32
ip address add 44.128.0.1/24 dev wgtest
ip address add 198.51.100.7/32 dev wgtest
ip link set wgtest up
cat > "$temp/tunnel.conf" <<CONF
[Interface]
PrivateKey = $theirs
Address = fe80::5/64, 44.128.0.10/24
PostUp = touch /tmp/owned
[Peer]
PublicKey = $(echo "$ours" | wg pubkey)
Endpoint = $gateway:44008
AllowedIPs = 0.0.0.0/0, ::/0
CONF
tunnel() {  # tunnel PUBLIC_PAGE: turn on 44Net the way the root helper does
    docker cp -q "$temp/tunnel.conf" $name:/root/tunnel.conf
    docker exec $name python3 -I -c '
import sys
sys.path.insert(0, "/usr/local/lib/wyse-reflector")
import reflectorconf as c
tunnel = c.parse_tunnel(open("/root/tunnel.conf").read())
form = {**c.form_values(c.load()), "access": "44net", "public_page": sys.argv[1]}
settings, errors = c.validate(form, True)
assert not errors, errors
c.apply(settings, tunnel)' "$1"
}
tunnel ''
for _ in $(seq 20); do ping -c1 -W1 44.128.0.10 >/dev/null 2>&1 && break; done
probe 44.128.0.10
ok "all three reflectors answer through the tunnel"
for file in /etc/wyse-reflector/44net.json /etc/wireguard/wyse44net.conf; do
    docker exec $name test -s $file
    if as_web cat $file; then fail "the web page's account can read $file"; fi
done
ok "the web page's account cannot read the tunnel's private key"
ip route add 44.128.0.10/32 dev wgtest src 198.51.100.7
probe 44.128.0.10
ok "they answer stations elsewhere on the internet"
closed() { if open_tcp 44.128.0.10 "$1"; then fail "TCP $1 is open to the tunnel ${2:-}"; fi; }
for port in 22 8080 8081; do closed $port; done
ok "the settings page is not reachable through the tunnel"
docker exec $name test ! -e /tmp/owned
ok "commands in the tunnel file did not run"
probe "$(address $name)"
open_tcp "$(address $name)" 8080
ok "the local network still reaches everything"
tunnel on
open_tcp 44.128.0.10 8081 || fail "public page"
closed 8080
has 'E2E Reflector' curl -sSf -m 5 http://44.128.0.10:8081/
[ "$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://44.128.0.10:8081/config)" = 404 ]
ok "the public status page is, and only that"
for _ in $(seq 45); do docker exec $name grep -q '": [1-9]' /run/wyse-reflector/tunnel.json 2>/dev/null && break; sleep 1; done
has 'Connected</span>' curl -sSf "http://$(address $name):8080/status"
ok "the dashboard shows the tunnel as connected"

docker restart $name >/dev/null
sleep 5
for _ in $(seq 30); do probe 44.128.0.10 && break; done
probe 44.128.0.10
closed 8080 "after a restart"
ok "everything comes back after a restart, firewall included"

# Updates, from a stand-in for GitHub: a good release, then one whose installer fails.
publish() { python3 - "$release" "$temp" "$1" "$2" <<'PY'
import hashlib, json, shutil, sys, tarfile
from pathlib import Path
release, temp, tag, breaks = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
folder, site = temp / tag, temp / 'site'
shutil.copytree(release, folder)
(folder / 'VERSION').write_text(tag + '\n')
if breaks:
    (folder / 'dashboard.py').write_text('raise SystemExit("broken release")\n')
    # Also a different reflector program, which will be running when it has to be put back.
    with (folder / 'bin/P25Reflector').open('ab') as program:
        program.write(b'changed')
listing = site / 'repos/dougbram72/wyse-reflector'
listing.mkdir(parents=True, exist_ok=True)
name = f'wyse-reflector-{tag}.tar.gz'
with tarfile.open(site / name, 'w:gz') as archive:
    archive.add(folder, 'wyse-reflector')
(site / 'SHA256SUMS').write_text(f'{hashlib.sha256((site / name).read_bytes()).hexdigest()}  {name}\n')
base = 'http://127.0.0.1:9000/'
(listing / 'releases').write_text(json.dumps([{'tag_name': tag, 'assets': [
    {'name': n, 'state': 'uploaded', 'browser_download_url': base + n} for n in (name, 'SHA256SUMS')]}]))
PY
docker exec $name rm -rf /root/site
docker cp -q "$temp/site" $name:/root/site
}
update() { docker exec -e WYSE_REFLECTOR_API=http://127.0.0.1:9000 $name wyse-reflector update install; }
pids() { docker exec $name systemctl show -p MainPID --value wyse-p25reflector wyse-ysfreflector wyse-nxdnreflector; }
publish v9.0.0 ''
docker exec -d $name python3 -m http.server 9000 --bind 127.0.0.1 --directory /root/site
sleep 1
before=$(pids)
update
has 'Release: v9.0.0' docker exec $name wyse-reflector status
if docker exec $name wyse-reflector status | grep 'NOT ANSWERING'; then fail "a reflector stopped"; fi
[ "$before" = "$(pids)" ]
ok "an update installs without dropping linked stations"
publish v9.1.0 broken
docker exec $name pkill -f 'http.server 9000' || true
docker exec -d $name python3 -m http.server 9000 --bind 127.0.0.1 --directory /root/site
sleep 1
if update; then fail "the broken release was accepted"; fi
has 'Release: v9.0.0' docker exec $name wyse-reflector status
for _ in $(seq 20); do open_tcp "$(address $name)" 8080 && break; sleep 1; done
[ "$(curl -s "http://$(address $name):8080/healthz")" = ok ]
docker exec $name cmp /root/release/bin/P25Reflector /usr/local/lib/wyse-reflector/bin/P25Reflector
probe "$(address $name)"
for unit in web.service collector.service apply.path tunnel.timer; do docker exec $name systemctl is-active "wyse-reflector-$unit" >/dev/null || fail "$unit is not running"; done
for mode in p25 ysf nxdn; do docker exec $name systemctl is-active wyse-${mode}reflector >/dev/null || fail "$mode is not running"; done
ok "a broken update is rolled back, running programs included"

# Leaving 44Net takes the tunnel down completely.
leave() {
docker exec $name python3 -I -c '
import sys
sys.path.insert(0, "/usr/local/lib/wyse-reflector")
import reflectorconf as c
settings, errors = c.validate({**c.form_values(c.load()), "access": "local"})
assert not errors, errors
c.apply(settings, c.load_tunnel())'
if docker exec $name ip link show wyse44net >/dev/null 2>&1; then fail "the tunnel is still up"; fi
if docker exec $name ip rule | grep -E 'lookup 44044|suppress_prefixlength'; then fail "the tunnel's routes are still there"; fi
if docker exec $name nft list tables | grep wg-quick; then fail "WireGuard's own firewall is still there"; fi
if docker exec $name nft list table inet wyse_reflector >/dev/null 2>&1; then fail "its firewall is still there"; fi
probe "$(address $name)"
}
has 'lookup 44044' docker exec $name ip rule
leave
ok "switching 44Net off removes the tunnel, its routes and its firewall"
tunnel ''
for _ in $(seq 20); do ping -c1 -W1 44.128.0.10 >/dev/null 2>&1 && break; done
probe 44.128.0.10
docker exec $name rm /etc/wireguard/wyse44net.conf    # Without it, wg-quick cannot take the tunnel down.
leave
ok "also when WireGuard cannot do its part"

start $name-new
python3 "$here/e2e.py" restore "$(address $name-new)" "$temp/backup.json"
echo "All device checks passed."

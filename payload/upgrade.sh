#!/bin/sh
# Bring a running device to this release; also installs on an existing Debian 13 system.
# "Backup & updates" on the web page runs this from a downloaded release. By hand, as root:
#   sh upgrade.sh
# Settings are kept. A reflector restarts only if its program or configuration changed.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "Run as root (su -)."; exit 1; }

missing=
for package in python3 python3-cryptography wireguard-tools nftables ca-certificates; do
    dpkg-query -W -f='${Status}' "$package" 2>/dev/null | grep -q 'ok installed' || missing="$missing $package"
done
if [ -n "$missing" ]; then
    apt-get update
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install $missing
fi

changed=
for mode in P25 YSF NXDN; do
    unit=wyse-$(echo "$mode" | tr '[:upper:]' '[:lower:]')reflector.service
    if ! cmp -s "bin/${mode}Reflector" "/usr/local/lib/wyse-reflector/bin/${mode}Reflector" ||
       ! cmp -s "$unit" "/etc/systemd/system/$unit"; then
        changed="$changed $unit"
    fi
done
sh install-files.sh
systemd-sysusers /etc/sysusers.d/wyse-reflector.conf
systemd-tmpfiles --create /etc/tmpfiles.d/wyse-reflector.conf
systemctl daemon-reload
systemctl enable wyse-reflector-web.service wyse-reflector-collector.service wyse-reflector-apply.path
systemctl start wyse-reflector-apply.path
for unit in $changed; do systemctl try-restart "$unit"; done
python3 -I -c 'import sys; sys.path.insert(0, "/usr/local/lib/wyse-reflector"); import reflectorconf; print("Settings:", reflectorconf.refresh())'
systemctl restart wyse-reflector-collector.service wyse-reflector-web.service

# The page must answer, or the updater puts the previous version back.
python3 -I - <<'PY'
import sys, time, urllib.request
for _ in range(40):
    try:
        if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).read() == b'ok':
            sys.exit(0)
    except OSError:
        time.sleep(0.5)
sys.exit('The web page does not answer.')
PY
echo "Wyse Reflector is ready: http://$(hostname -I | cut -d' ' -f1):8080"

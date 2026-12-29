#!/bin/sh
# Copy this release's files into place: sh install-files.sh [TARGET]
# TARGET is /target in the Debian installer, and empty on a running device.
set -eu
cd "$(dirname "$0")"
target=${1:-}
lib=$target/usr/local/lib/wyse-reflector
units=$target/etc/systemd/system
umask 022
mkdir -p "$lib/bin" "$units/wg-quick@wyse44net.service.d" "$target/etc/wyse-reflector" "$target/usr/local/sbin" \
    "$target/etc/sysusers.d" "$target/etc/tmpfiles.d" "$target/etc/issue.d"

put() {     # put MODE FROM TO: replace in one step, so a running program keeps its old file
    cp "$2" "$3.new"
    chmod "$1" "$3.new"
    mv -f "$3.new" "$3"
}
for file in reflectorconf.py reflectorupdate.py collector.py dashboard.py tunnel-state Doto-subset.woff Doto-OFL.txt; do
    put 0644 "$file" "$lib/$file"
done
for file in P25Reflector YSFReflector NXDNReflector; do put 0755 "bin/$file" "$lib/bin/$file"; done
for file in wyse-reflector wyse-reflector-apply; do put 0755 "$file" "$target/usr/local/sbin/$file"; done
for file in wyse-*.service wyse-*.path wyse-*.timer; do put 0644 "$file" "$units/$file"; done
put 0644 tunnel-retry.conf "$units/wg-quick@wyse44net.service.d/10-wyse-reflector.conf"
put 0644 wyse-reflector.sysusers "$target/etc/sysusers.d/wyse-reflector.conf"
put 0644 wyse-reflector.tmpfiles "$target/etc/tmpfiles.d/wyse-reflector.conf"
put 0644 wyse-reflector.issue "$target/etc/issue.d/wyse-reflector.issue"
# The release this is. An untagged build has none, and shows as unknown.
if [ -f VERSION ]; then put 0644 VERSION "$lib/VERSION"; else : > "$lib/VERSION"; fi

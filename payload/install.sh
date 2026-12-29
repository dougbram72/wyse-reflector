#!/bin/sh
# Runs in the Debian installer, from the preseed's late_command.
set -eu
media=/cdrom/reflector
mkdir -p /target/tmp/wyse-reflector-debs
cp "$media"/debs/*.deb /target/tmp/wyse-reflector-debs/
set --
for package in /target/tmp/wyse-reflector-debs/*.deb; do set -- "$@" "${package#/target}"; done
in-target env DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install "$@"
rm -f /target/tmp/wyse-reflector-debs/*.deb
rmdir /target/tmp/wyse-reflector-debs
sh "$media/install-files.sh" /target
in-target systemd-sysusers /etc/sysusers.d/wyse-reflector.conf
in-target systemctl --root=/ enable wyse-reflector-web.service wyse-reflector-collector.service wyse-reflector-apply.path

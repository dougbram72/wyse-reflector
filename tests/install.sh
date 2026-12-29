#!/bin/bash
# Install from the USB image in a virtual PC with UEFI, set it up, and restore its backup on a
# second fresh install: tests/install.sh IMAGE.iso OUTPUT_FOLDER
# Needs qemu-system-x86, qemu-utils, ovmf, xorriso, cpio, socat, python3-cryptography and /dev/kvm.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
iso=$(realpath "$1")
mkdir -p "$2"
out=$(realpath "$2")
temp=$(mktemp -d)
trap 'kill $(jobs -p) 2>/dev/null || true' EXIT
code=/usr/share/OVMF/OVMF_CODE_4M.fd
vars=/usr/share/OVMF/OVMF_VARS_4M.fd
common=(-machine q35 -enable-kvm -cpu host -smp 2 -m 2048 -display none -device virtio-rng-pci)
firmware() { cp $vars "$temp/$1.fd"; echo "-drive if=pflash,format=raw,readonly=on,file=$code -drive if=pflash,format=raw,file=$temp/$1.fd"; }
shot() { echo "screendump $out/$2.ppm" | socat - "UNIX-CONNECT:$temp/$1.sock" >/dev/null; }

# The boot menu, as a person would see it. It runs beside the installation below.
menu_screens() {
local menu
# shellcheck disable=SC2046
qemu-system-x86_64 "${common[@]}" $(firmware menu) -drive "file=$iso,format=raw,if=none,id=usb,readonly=on" -device qemu-xhci \
    -device usb-storage,drive=usb,bootindex=0 -monitor "unix:$temp/menu.sock,server,nowait" &
menu=$!
sleep 25
shot menu boot-menu
echo 'sendkey ret' | socat - "UNIX-CONNECT:$temp/menu.sock" >/dev/null
sleep 40
shot menu installer
kill $menu
wait $menu 2>/dev/null || true
}
menu_screens &
menu_job=$!

# Install, with the questions a person would answer supplied in the installer's memory disk. The
# image's own preseed file still does everything that is ours.
xorriso -osirrox on -indev "$iso" -extract /install.amd/vmlinuz "$temp/vmlinuz" -extract /install.amd/initrd.gz "$temp/initrd.gz" 2>/dev/null
chmod u+w "$temp/vmlinuz" "$temp/initrd.gz"
cat > "$temp/preseed.cfg" <<'PRESEED'
d-i debian-installer/locale string en_US.UTF-8
d-i keyboard-configuration/xkb-keymap select us
d-i netcfg/choose_interface select auto
d-i netcfg/get_domain string
d-i passwd/make-user boolean false
d-i passwd/root-password password only-for-this-test
d-i passwd/root-password-again password only-for-this-test
d-i time/zone string UTC
d-i partman-auto/disk string /dev/sda
d-i partman-auto/method string regular
d-i partman-auto/choose_recipe select atomic
d-i partman-partitioning/confirm_write_new_label boolean true
d-i partman/choose_partition select finish
d-i partman/confirm boolean true
d-i partman/confirm_nooverwrite boolean true
d-i apt-setup/cdrom/set-first boolean false
d-i grub-installer/only_debian boolean true
d-i finish-install/reboot_in_progress note
d-i debian-installer/exit/poweroff boolean true
PRESEED
(cd "$temp" && echo preseed.cfg | cpio -o -H newc 2>/dev/null | gzip) >> "$temp/initrd.gz"
qemu-img create -q -f qcow2 "$temp/disk.qcow2" 7G
# shellcheck disable=SC2046
timeout 2400 qemu-system-x86_64 "${common[@]}" $(firmware disk) -drive "file=$temp/disk.qcow2,if=none,id=disk" -device ich9-ahci,id=sata \
    -device ide-hd,drive=disk,bus=sata.0 -drive "file=$iso,format=raw,if=none,id=usb,readonly=on" -device qemu-xhci -device usb-storage,drive=usb \
    -nic user,model=virtio -kernel "$temp/vmlinuz" -initrd "$temp/initrd.gz" -serial "file:$out/installer.log" -monitor "unix:$temp/disk.sock,server,nowait" \
    -append "auto=true priority=critical preseed/file=/cdrom/reflector/preseed.cfg DEBIAN_FRONTEND=text console=ttyS0" &
install=$!
while kill -0 $install 2>/dev/null; do
    sleep 10
    # Every question has an answer above, so a prompt would wait for ever.
    if grep -aq "Prompt: '?' for help" "$out/installer.log"; then
        echo "The installer asked something the test does not answer:"
        tail -c 2000 "$out/installer.log"
        kill $install
        exit 1
    fi
done
wait $menu_job || echo "The boot menu screens could not be taken."
wait $install || { tail -c 3000 "$out/installer.log"; exit 1; }
echo "ok   installed from the image"
qemu-img info "$temp/disk.qcow2" | grep 'disk size'

boot() {    # boot NAME: start a copy of the freshly installed disk
    qemu-img create -q -f qcow2 -b "$temp/disk.qcow2" -F qcow2 "$temp/$1.qcow2"
    cp "$temp/disk.fd" "$temp/$1.fd"
    qemu-system-x86_64 "${common[@]}" -drive if=pflash,format=raw,readonly=on,file=$code -drive "if=pflash,format=raw,file=$temp/$1.fd" \
        -drive "file=$temp/$1.qcow2,if=none,id=disk" -device ich9-ahci,id=sata -device ide-hd,drive=disk,bus=sata.0 \
        -nic "user,model=virtio,hostfwd=tcp:127.0.0.1:8080-:8080,hostfwd=udp:127.0.0.1:41000-:41000,hostfwd=udp:127.0.0.1:42000-:42000,hostfwd=udp:127.0.0.1:41400-:41400" \
        -monitor "unix:$temp/$1.sock,server,nowait" &
    vm=$!
}
boot first
python3 "$here/e2e.py" setup 127.0.0.1 "$temp/backup.json" || { shot first failed; exit 1; }
shot first login-screen
kill $vm
wait $vm 2>/dev/null || true
boot second
python3 "$here/e2e.py" restore 127.0.0.1 "$temp/backup.json" || { shot second failed; exit 1; }
echo "All install checks passed."

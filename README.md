# Wyse Reflector

Turn a Wyse 3040 thin client, or another small 64-bit PC, into an amateur radio digital voice reflector:
**YSF** (System Fusion), **P25** and **NXDN**, in any combination.

Write the image to a USB stick, install it, and finish in a web browser. A setup wizard asks the questions.

- **Setup wizard** for the reflectors and how stations reach them
- **44Net**: a free public address for licensed amateurs, through a WireGuard tunnel. No changes to your router
- **DVRef**: shows the details to enter, checks that each reflector answers, and shows when DVRef's checker has reached your P25 or NXDN reflector
- **Dashboard**: who is linked, who is talking, recent activity. Optionally public
- **Backup file**: if the device fails, install the image on another one, load the file and carry on
- **Updates** from this page's releases, with the previous version put back if one fails

> **Early version.** Tried on a real Wyse 3040, and every release is also installed and tested in a virtual PC before it is published.

## Install

**The installer erases the device's internal drive.**

1. Download `Wyse-Reflector-<version>-amd64.iso` from [Releases](https://github.com/dougbram72/wyse-reflector/releases).
2. Write it to a USB stick of 2 GB or more. In [Rufus](https://rufus.ie), choose **DD image** mode when asked.
3. Connect the device to your network with a cable, plus a screen and keyboard for the installation. Start it from the USB stick
   (on a Wyse 3040, press **F12** at power-up).
4. Choose **Install Debian + Wyse Reflector** and answer the Debian installer's questions. Keep the root password safe.
5. When it restarts, remove the USB stick. The screen shows an address such as `http://192.168.1.50:8080`. Open it on another
   computer on the same network, soon after installing: whoever opens it first chooses the settings password.

## 44Net

You need a 44Net account with a verified callsign. Create a tunnel for a single device at
[connect.44net.cloud](https://connect.44net.cloud), download its WireGuard file and choose that file in the wizard.

All of the device's internet traffic then goes through the tunnel. From the tunnel only the reflector ports can be reached, plus the
read-only status page if you turn it on. Commands inside the WireGuard file are ignored.

## Port forwarding

Forward the UDP ports the wizard lists to the device, and reserve its address in your router. **Never forward port 8080**, the
settings page.

## DVRef

You add the reflector on [dvref.com](https://dvref.com) with your own account. The **DVRef** page on the device lists what to enter.
A YSF reflector can run before it has a number; enter the number in Settings once DVRef gives you one.

## Backups

**Backup & updates → Download backup** saves every setting, the block list and the 44Net tunnel in one file. Set a password for it:
the file holds your 44Net private key. The settings page's own password is not included; you choose a new one on the new device.

To replace a device, install the image on the new one, choose a password, then **Restore a backup**. Turn the old device off first,
because two devices cannot share a tunnel. With port forwarding, point the router at the new device.

## From a shell

As root (`su -`):

```
wyse-reflector status
wyse-reflector password          set a new settings password
wyse-reflector backup FILE
wyse-reflector restore FILE
wyse-reflector update [install]
```

## Good to know

- Each reflector carries one mode. Linking YSF to P25, for example, needs voice transcoding, which this does not do.
- On P25 and NXDN, stations show by radio ID, and blocking a person needs their radio ID.
- A hotspot running [wyse3040](https://github.com/dougbram72/wyse3040) can show this reflector's nodes: set its
  *Connected nodes feed* to `http://<reflector address>:8080/nodes.json`.

## Build it yourself

On Debian 13:

```
apt install git make g++ python3 xorriso
sh build/build-reflectors.sh
python3 build/bundle.py
python3 build/build-iso.py
```

The image is in `build/dist/`. An existing Debian 13 system can be converted instead: unpack a release's `.tar.gz` and run
`sh upgrade.sh` as root.

`python3 tests/test_units.py` runs the quick tests. `tests/device.sh` and `tests/install.sh` test a running system and the image; see
`.github/workflows/build.yml`. Pushing a tag like `v0.1.0` publishes a release once every test has passed.

## Credits

The reflectors are [DVReflectors](https://github.com/g4klx/DVReflectors) by Jonathan Naylor G4KLX and contributors (GPL-2.0); each
release includes their source. The display font is [Doto](https://github.com/oliverlalan/Doto) (SIL Open Font License).
The image is based on [Debian](https://www.debian.org).

#!/usr/bin/env python3
"""Pack a release: python3 build/bundle.py [vX.Y.Z]   (after build-reflectors.sh)

Makes build/dist/wyse-reflector/ (which build-iso.py also uses) and
build/dist/wyse-reflector-<tag>.tar.gz, the file devices download to update themselves.
"""
import re
import shutil
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / 'build' / 'dist'
PROGRAMS = ('P25Reflector', 'YSFReflector', 'NXDNReflector')


def main(tag=''):
    if tag and not re.fullmatch(r'v\d+\.\d+\.\d+', tag):
        raise SystemExit('The tag must look like v1.2.3.')
    folder = DIST / 'wyse-reflector'
    if folder.exists():
        shutil.rmtree(folder)
    shutil.copytree(ROOT / 'payload', folder, ignore=shutil.ignore_patterns('__pycache__', 'VERSION', 'bin', 'debs'))
    (folder / 'bin').mkdir()
    for name in PROGRAMS:
        shutil.copy(ROOT / 'build' / 'work' / 'bin' / name, folder / 'bin' / name)
    if tag:
        (folder / 'VERSION').write_text(tag + '\n', encoding='ascii', newline='\n')

    def plain(info):
        info.uid = info.gid = 0
        info.uname = info.gname = 'root'
        info.mode = 0o755 if info.isdir() or '/bin/' in info.name else 0o644
        return info

    path = DIST / f'wyse-reflector-{tag or "untagged"}.tar.gz'
    with tarfile.open(path, 'w:gz') as archive:
        archive.add(folder, 'wyse-reflector', filter=plain)
    print(f'{path} ({path.stat().st_size // 1024} KB)')


if __name__ == '__main__':
    main(*sys.argv[1:2])

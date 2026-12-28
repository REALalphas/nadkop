#!/usr/bin/env python3
"""Prepare a static mirror of an already published OpenWrt release."""

import hashlib
import json
from pathlib import Path
import re
import shutil
import sys


MIRROR = 'https://realalphas.github.io/nadkop'
LANDING_PAGE = Path(__file__).resolve().parents[1] / 'docs/openwrt-downloads.html'


def sha256(path):
    with path.open('rb') as asset:
        return hashlib.file_digest(asset, 'sha256').hexdigest()


def mirror(assets, site, tag):
    getter = (assets / 'get-nadkop.sh').read_text()
    versions = {}
    for package in ('CORE', 'UI', 'NFQWS'):
        pattern = rf'^{package}="\$\{{NADKOP_{package}:-([0-9.]+-r[0-9]+)\}}"$'
        match = re.search(pattern, getter, re.M)
        if not match:
            raise ValueError(f'Missing {package} version in get-nadkop.sh')
        versions[package] = match[1]
    ui = versions['UI']
    if tag != f'v{ui}':
        raise ValueError(f'{tag} does not match the installer version v{ui}')

    names = ['get-nadkop.sh', 'install-openwrt.sh',
             f'luci-app-nadkop-{ui}.apk', f'luci-app-nadkop_{ui}_all.ipk']
    for package, version in (('nadkop', versions['CORE']), ('nadkop-nfqws', versions['NFQWS'])):
        for arch in ('x86_64', 'aarch64'):
            names.extend((f'{package}-{version}-{arch}.apk', f'{package}_{version}_{arch}.ipk'))
    checksums = {name: digest for digest, name in
                 (line.split() for line in (assets / 'sha256sums').read_text().splitlines())}
    for name in names:
        if checksums.get(name) != sha256(assets / name):
            raise ValueError(f'Release checksum missing or invalid for {name}')

    release_path = f'releases/{tag}'
    upstream = f'https://github.com/REALalphas/nadkop/releases/download/{tag}'
    getter, replacements = re.subn(
        '^' + re.escape('BASE_URL="${1:-' + upstream + '}"') + '$',
        'BASE_URL="${1:-' + f'{MIRROR}/{release_path}' + '}"', getter, flags=re.M)
    if replacements != 1:
        raise ValueError('Missing expected default release URL in get-nadkop.sh')

    manifest = json.dumps({
        'tag': tag,
        'core': versions['CORE'],
        'ui': ui,
        'nfqws': versions['NFQWS'],
        'baseURL': f'{MIRROR}/{release_path}',
    }, indent=2) + '\n'

    release = site / release_path
    release.mkdir(parents=True, exist_ok=True)
    (release / 'get-nadkop.sh').write_text(getter)
    (release / 'latest.json').write_text(manifest, encoding='utf-8')
    for name in names[1:] + ['source.tar.gz']:
        shutil.copyfile(assets / name, release / name)
    (release / 'sha256sums').write_text(''.join(
        f'{sha256(release / name)}  {name}\n' for name in sorted(names + ['latest.json', 'source.tar.gz'])))
    (site / 'get-nadkop.sh').write_text(getter)
    (site / 'latest.json').write_text(manifest, encoding='utf-8')
    page = LANDING_PAGE.read_text(encoding='utf-8')
    (site / 'index.html').write_text(
        page.replace('@TAG@', tag).replace('@MIRROR@', MIRROR), encoding='utf-8')
    (site / '.nojekyll').touch()


if __name__ == '__main__':
    if len(sys.argv) != 4:
        sys.exit(f'Usage: {sys.argv[0]} ASSETS SITE TAG')
    try:
        mirror(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
    except (OSError, ValueError) as error:
        sys.exit(str(error))

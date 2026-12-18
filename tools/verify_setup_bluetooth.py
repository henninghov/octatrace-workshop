#!/usr/bin/env python3
"""Check the firmware-owned BLE setup interface and exact local contract bytes."""
import hashlib
import json
from pathlib import Path
import runpy

PROFILE = 'octatrace-setup-bluetooth'
MANIFEST_SHA256 = 'ac7d0de004133788b6f806b07398f98028b66588c381a5ff2f2be5eb5c2f6fac'


def check(ok, detail):
    if not ok:
        raise ValueError('Setup Bluetooth contract mismatch: ' + detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def verify(root):
    root = root.resolve()
    pin = json.loads((root / 'setup-bluetooth.lock.json').read_text())
    prefix = 'contracts' if (root / 'firmware/octatrace').is_dir() else 'vendor'
    check(type(pin['version']) is int and (pin['profile'], pin['version'], pin['source_repository'], pin['path']) ==
          (PROFILE, 1, 'octatrace-firmware', prefix + '/setup-bluetooth'), 'profile')
    manifest = {key: pin[key] for key in ('files', 'dependencies')}
    check(sha(json.dumps(manifest, sort_keys=True).encode()) == MANIFEST_SHA256, 'manifest')
    folder = root / pin['path']
    check({p.name for p in folder.iterdir() if p.name != '__pycache__'} == set(pin['files']), 'inventory')
    for family, files in [('setup-bluetooth', pin['files']), *pin['dependencies'].items()]:
        location = root / prefix / family
        check(location.resolve() == location, family)
        if family != 'setup-bluetooth':
            dependency = json.loads((root / (family + '.lock.json')).read_text())
            check(dependency['files'] == files and dependency['path'] == prefix + '/' + family, family)
        for name, digest in files.items():
            path = location / name
            check(not path.is_symlink() and sha(path.read_bytes()) == digest, family + '/' + name)

    profile = json.loads((folder / 'profile.json').read_text())
    vectors = json.loads((folder / 'vectors.json').read_text())
    ref = runpy.run_path(str(folder / 'reference.py'))
    operations = {int(code): (spec['route'], spec['required']) for code, spec in profile['operations'].items()}
    check(operations == ref['OPERATIONS'], 'operation capabilities')
    install_bit = profile['features']['authority_install']
    check(install_bit == ref['AUTHORITY_INSTALL'], 'installation capability')
    check({str(code): operations[code][1] | install_bit for code in ref['INSTALL_OPERATIONS']} ==
          profile['authority_install']['extended_masks'], 'installation masks')
    ordered_bit = profile['features']['ordered_install']
    check(ordered_bit == ref['ORDERED_INSTALL'], 'ordered installation capability')
    check({str(code): operations[code][1] | install_bit | ordered_bit for code in ref['ORDERED_OPERATIONS']} ==
          profile['authority_install']['ordered_masks'], 'ordered installation masks')
    for case in vectors['exchanges']:
        offer = bytes.fromhex(case['hello'])
        try:
            reply = ref['respond'](offer, case['route'], case['local'], supports_v1=case['v1'])
        except ValueError:
            reply = None
        check((reply.hex() if reply else None) == case['reply'], case['case'])
        check(bool(reply and reply[1] == ref['SELECT']) == case['compatible'], case['case'])
    target = vectors['find']
    ticket = ref['Selection'](1, ref['PHONE_LINK'], 2, 2)
    for name, kind in [('request', ref['FIND']), ('matched', ref['CANDIDATE_MATCHES']), ('ended', ref['SEARCH_ENDED'])]:
        check(ref['target_message'](ticket, kind, target['target']).hex() == target[name], name)
    ordered = vectors['ordered_result']
    relay = ref['Selection'](1, ref['PHONE_LINK'], 3, 3, authority_install=True, ordered_install=True)
    check(ref['ordered_install_result'](relay, ordered['delivery']).hex() == ordered['verified'], 'ordered result')
    direct = vectors['link_ordered_result']
    link = ref['Selection'](1, ref['PHONE_LINK'], 5, 3, authority_install=True, ordered_install=True)
    check(ref['link_install_result'](link, direct['delivery']).hex() == direct['verified'], 'ordered LINK result')
    return {'profile': PROFILE, 'version': 1, 'manifest_sha256': MANIFEST_SHA256,
            'exchanges': len(vectors['exchanges']), 'target_messages': 3, 'level': 'host contract', 'result': 'pass'}


if __name__ == '__main__':
    print(json.dumps(verify(Path(__file__).resolve().parents[1]), sort_keys=True))

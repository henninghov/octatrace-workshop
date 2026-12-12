#!/usr/bin/env python3
"""Verify the local signed bootstrap profile before running its public byte fixtures."""
import json
from pathlib import Path
import runpy
from types import SimpleNamespace

import verify_setup_bluetooth as bluetooth

MANIFEST_SHA256 = '7cc3766e8762e725d1f336d00c829440a12d20059e418fc1ac9b708bd89ac917'


def verify_credential_discovery(ref, vectors):
    case = vectors['credential_discovery']
    target = vectors['target']
    ticket = SimpleNamespace(route=2, operation=4, request=case['request'], generation=1)
    connection = SimpleNamespace(selected=ticket)
    request = bytes.fromhex(case['request_hex'])
    transfer = vectors['transfer']
    bluetooth.check(ref['credential_request'](ticket, target) == request, 'credential request')
    for op, name in ((ref['OPEN'], 'response_open_hex'), (ref['ACCEPT'], 'response_accept_hex')):
        out = ref['control'](op, 'core_credential', transfer, target)
        bluetooth.check(out.hex() == case[name] and ref['parse'](out) ==
                        (op, 'core_credential', transfer, target), 'credential response')

    def denied(action):
        try:
            action()
        except ValueError:
            return
        raise ValueError('Invalid credential request accepted')

    now = 0
    budget = ref['Budget'](lambda: now, 10)
    gate = ref['CoreCredentialRequest'](connection, target)
    stale = SimpleNamespace(route=2, operation=4, request=ticket.request, generation=2)
    wrong_route = SimpleNamespace(route=1, operation=4, request=ticket.request, generation=1)
    wrong_operation = SimpleNamespace(route=2, operation=3, request=ticket.request, generation=1)
    denied(lambda: ref['parse'](request))
    denied(lambda: gate.accept(stale, request, budget))
    denied(lambda: gate.accept(None, request, budget))
    for invalid in (request[:-1], *(request[:i] + bytes([request[i] ^ 1]) + request[i+1:]
                                    for i in (0, 1, 2, 4, 19))):
        denied(lambda: gate.accept(ticket, invalid, budget))
    for selection in (wrong_route, wrong_operation):
        connection.selected = selection
        denied(lambda: gate.accept(selection, request, budget))
    connection.selected = ticket
    gate.accept(ticket, request, budget)
    denied(lambda: gate.accept(ticket, request, budget))
    fresh_gate = ref['CoreCredentialRequest'](connection, target)
    now = 10
    denied(lambda: fresh_gate.accept(ticket, request, budget))


def verify_find_context(ref, bluetooth_ref, vectors):
    target, correlation = vectors['target'], vectors['delivery']
    selection = bluetooth_ref['Selection']
    extended = selection(1, 1, 2, 1, True)
    legacy = selection(1, 1, 2, 2)
    connection = SimpleNamespace(selected=extended)
    receiver = ref['ReceiveLane'](connection, False)
    budget = ref['Budget'](lambda: 0, 10)
    for transfer, kind in enumerate(('core_owner', 'link_owner', 'pair_grant'), 1):
        offer = ref['control'](ref['OPEN'], kind, transfer, correlation)
        bluetooth.check(receiver.offer(extended, offer, target, budget) ==
                        ref['control'](ref['ACCEPT'], kind, transfer, correlation), kind)
        receiver.close()
    for kind in ('core_credential', 'ownership_receipt', 'phone_custody', 'installation_report'):
        offer = ref['control'](ref['OPEN'], kind, 4, correlation)
        bluetooth.check(receiver.offer(extended, offer, target, budget) ==
                        ref['control'](ref['REFUSE'], kind, 4, correlation), kind)
    connection.selected = legacy
    try:
        receiver.offer(legacy, ref['control'](ref['OPEN'], 'core_owner', 4, correlation), target, budget)
    except ValueError:
        return
    raise ValueError('Legacy FIND accepted signed context')


def verify_install_records(ref, bluetooth_ref, transfer_vectors):
    selection = bluetooth_ref['Selection']
    for row in transfer_vectors['valid']:
        fields = row['fields']
        kind = fields['kind']
        if kind not in ref['WIRE']['INSTALL_KINDS']:
            continue
        target, delivery = fields['device_uuid'], fields['correlation_uuid']
        scope = (delivery, kind)
        upstream = kind == 'authority_attempt_challenge'
        offer = ref['control'](ref['OPEN'], kind, row['transfer'], delivery)
        accepted = ref['control'](ref['ACCEPT'], kind, row['transfer'], delivery)
        refused = ref['control'](ref['REFUSE'], kind, row['transfer'], delivery)
        for route, operation in ((1, 3), (2, 4), (1, 5)):
            ordered = kind in ('authority_ordered_release', 'enrolled_phone_key')
            ticket = selection(1, route, operation, 1, authority_install=True, ordered_install=ordered)
            connection = SimpleNamespace(selected=ticket)
            budget = ref['Budget'](lambda: 0, 10)
            lane = ref['ReceiveLane'](connection, upstream)
            wrong_direction = ref['ReceiveLane'](connection, not upstream)
            bluetooth.check(wrong_direction.offer(ticket, offer, target, budget, install_scope=scope) ==
                            refused, 'wrong installation direction')
            for wrong_scope in (None, (target, kind), (delivery, 'ownership_receipt')):
                bluetooth.check(lane.offer(ticket, offer, target, budget, install_scope=wrong_scope) ==
                                refused, 'wrong installation scope')
            legacy = selection(1, route, operation, 2)
            connection.selected = legacy
            bluetooth.check(lane.offer(legacy, offer, target, budget, install_scope=scope) ==
                            refused, 'legacy installation offer')
            connection.selected = ticket
            if kind in ref['RELEASES']:
                wrong_version = selection(1, route, operation, 2, authority_install=True,
                                          ordered_install=not ordered)
                connection.selected = wrong_version
                bluetooth.check(lane.offer(wrong_version, offer, target, budget, install_scope=scope) ==
                                refused, 'installation release format mismatch')
                connection.selected = ticket
            if ((operation == 3 and kind not in (*ref['RELEASES'], 'core_enrollment')) or
                    (operation == 5 and kind == 'core_enrollment') or
                    (kind == 'enrolled_phone_key' and operation != 5)):
                bluetooth.check(lane.offer(ticket, offer, target, budget, install_scope=scope) ==
                                refused, 'installation record belongs to a different hop')
                continue
            bluetooth.check(lane.offer(ticket, offer, target, budget, install_scope=scope) ==
                            accepted, 'installation admission')
            for frame in reversed(row['frames']):
                record = lane.receive(ticket, bytes.fromhex(frame))
            bluetooth.check(record.selector == kind and record.record.body.hex() == fields['body_hex'],
                            'original installation bytes')
            bluetooth.check(lane.offer(ticket, offer, target, budget, install_scope=scope) ==
                            refused, 'retired installation transfer')


def verify(root):
    root = root.resolve()
    # This also checks the actual framing, storage and factory-credential snapshots.
    bluetooth.verify(root)
    prefix = 'contracts' if (root / 'firmware/octatrace').is_dir() else 'vendor'
    pin = json.loads((root / 'setup-bootstrap.lock.json').read_text())
    expected = {'profile':'octatrace-setup-bootstrap', 'version':1, 'source_repository':'octatrace-firmware',
                'path':prefix + '/setup-bootstrap'}
    bluetooth.check(all(pin[k] == v and type(pin[k]) is type(v) for k, v in expected.items()), 'bootstrap pin')
    manifest = {k:pin[k] for k in ('files', 'dependencies')}
    bluetooth.check(bluetooth.sha(json.dumps(manifest, sort_keys=True).encode()) == MANIFEST_SHA256, 'bootstrap manifest')
    folder = root / pin['path']
    bluetooth.check({p.name for p in folder.iterdir() if p.name != '__pycache__'} == set(pin['files']), 'bootstrap inventory')
    for family, files in [('setup-bootstrap', pin['files']), *pin['dependencies'].items()]:
        path = root / prefix / family
        bluetooth.check(path.resolve() == path, family)
        if family != 'setup-bootstrap':
            dep = json.loads((root / (family + '.lock.json')).read_text())
            bluetooth.check(dep['files'] == files and dep['path'] == prefix + '/' + family, family)
        for name, digest in files.items():
            item = path / name
            bluetooth.check(not item.is_symlink() and bluetooth.sha(item.read_bytes()) == digest, name)
    ref = runpy.run_path(str(folder/'reference.py'))
    vectors = json.loads((folder/'vectors.json').read_text())
    verify_credential_discovery(ref, vectors)
    bluetooth_ref = runpy.run_path(str(root / prefix / 'setup-bluetooth' / 'reference.py'))
    verify_find_context(ref, bluetooth_ref, vectors)
    transfer_vectors = json.loads((root / prefix / 'setup-transfer' / 'vectors.json').read_text())
    verify_install_records(ref, bluetooth_ref, transfer_vectors)
    for name, code, kind, hex_bytes in vectors['control']:
        fields = (code, kind, vectors['transfer'], vectors['delivery'])
        bluetooth.check(ref['control'](*fields).hex() == hex_bytes and ref['parse'](bytes.fromhex(hex_bytes)) == fields, name)
    for invalid in vectors['invalid']:
        malformed = bytes.fromhex(invalid)
        try:
            parsed = ref['parse'](malformed)
        except ValueError:
            parsed = None
        bluetooth.check(parsed is None, 'invalid OPEN accepted')
    body = bytes.fromhex(vectors['custody_body_hex'])
    wire = ref['WIRE']
    record = wire['encode']('phone_custody', vectors['target'], vectors['delivery'], body)
    bluetooth.check(record[36:68].hex() == vectors['custody_sha256_of_body'] and record[68:] == body
                    and len(wire['frames'](record, vectors['transfer'])) == 9, 'typed phone custody')
    signed = json.loads((folder/'signed-report.json').read_text())
    fields = signed['fields']
    receipt = wire['encode']('phone_custody', fields['target_uuid'], fields['delivery_uuid'],
                             bytes.fromhex(signed['signed_content_sha256']))
    bluetooth.check(signed['synthetic'] is True and receipt.hex() == signed['custody_record_hex'], 'C6 custody fixture')
    return {'profile':pin['profile'], 'version':1, 'manifest_sha256':MANIFEST_SHA256, 'control':len(vectors['control']),
            'invalid':len(vectors['invalid']), 'credential_discovery':1, 'custody_frames':9,
            'result':'pass', 'level':'host contract'}


if __name__ == '__main__':
    print(json.dumps(verify(Path(__file__).resolve().parents[1]), sort_keys=True))

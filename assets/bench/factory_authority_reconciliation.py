"""Extend the factory authority scan with read-only CORE empty-store evidence."""
import json
from pathlib import Path
import subprocess
import sys


def inspect(client, selection, emit):
    import authority_inspection
    import first_setup

    empty_stores = []

    def observe(row):
        if 'scan' in row and row['frame']['state'] == 3:
            previous = client.client.validator
            try:
                client.client.validator = first_setup.validate_frame
                status = client.request('first-setup-status')
            finally:
                client.client.validator = previous
            digests = status['peer_digest'], status['journal_digest']
            if status['phase'] != first_setup.IDLE or any(digest == '0' * 64 for digest in digests):
                raise ValueError('CORE peer and authority stores did not both verify empty')
            empty_stores.append(digests)
        emit(row)

    result = authority_inspection.run(client, selection, observe)
    if result['classification'] == 'existing':
        if len(empty_stores) != 2 or empty_stores[0] != empty_stores[1]:
            raise ValueError('CORE empty-store readbacks differ')
        result['initialized_empty'] = True
    return result


def main():
    sys.path.insert(0, str(Path(sys.argv[1]).resolve() / 'tools'))
    import authority_inspection
    from provision import unique_object
    from provision_platform import open_client

    raw = sys.stdin.buffer.read(8193)
    if len(raw) > 8192:
        raise ValueError('Selection exceeds limit')
    selection = json.loads(raw, object_pairs_hook=unique_object)
    if selection.get('role') != 'Core':
        raise ValueError('CORE storage reconciliation requires a CORE')
    authority_inspection.check_image(selection)
    with open_client(selection['hardware'], selection['source'], 'Core') as client:
        result = inspect(client, selection, lambda row: print(json.dumps(row), flush=True))
    print(json.dumps({'result': result}), flush=True)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit('CORE storage reconciliation stopped: ' + str(error))

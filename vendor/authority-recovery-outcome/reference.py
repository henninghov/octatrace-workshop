"""Consumer projection of observations verified by the authority worker's owner."""

import json
from pathlib import Path

from jsonschema import Draft202012Validator


_SCHEMA = Path(__file__).with_name('observation.schema.json')
_VALIDATOR = Draft202012Validator(json.loads(_SCHEMA.read_text()))
_RECOGNIZED = {'report_pending', 'unchanged_base', 'matching_pending'}


def assess(observation):
    """Return (outcome, next_action) for a retained attempt and current inspection.

    A null worker represents a lost or unobserved reply. A null inspection
    means no current read was available to the consumer. The producer validates
    provenance and freshness before supplying either observation. Actions are
    consumer guidance. Authorization stays with the guarded device worker.
    """
    if not _VALIDATOR.is_valid(observation):
        return 'unsafe_or_unknown', 'review'
    operation = observation['operation']
    worker = observation['worker']
    inspection = observation['inspection']
    if worker and (worker['operation'] != operation or worker['attempt_uuid'] != observation['attempt_uuid']):
        return 'unsafe_or_unknown', 'review'
    if inspection and inspection['operation'] != operation:
        return 'unsafe_or_unknown', 'review'

    position = inspection['position'] if inspection else None
    result = worker['result'] if worker else None
    if position == 'review' or (result == 'installed' and position in _RECOGNIZED):
        return 'unsafe_or_unknown', 'review'
    if position == 'unavailable':
        return 'unsafe_or_unknown', 'recheck'
    if result == 'installed' or position == 'complete':
        return 'installed', 'done'
    if result in {'full', 'assistance_required'}:
        return 'assistance_required', 'review'
    if result == 'recovery_required':
        return 'unsafe_or_unknown', 'review'
    if result == 'interrupted' or position in _RECOGNIZED:
        return 'assistance_required', 'recheck'
    if result == 'rejected':
        return 'unsafe_or_unknown', 'review'
    return 'unsafe_or_unknown', 'recheck'

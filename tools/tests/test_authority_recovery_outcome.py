import hashlib
import json
from pathlib import Path
import runpy
import unittest


ROOT = next(parent for parent in Path(__file__).resolve().parents
            if (parent / 'authority-recovery-outcome.lock.json').is_file())
LOCK = json.loads((ROOT / 'authority-recovery-outcome.lock.json').read_text())
CONTRACT = ROOT / LOCK['path']
OPERATION = {'role': 'Core', 'target_uuid': '99000000-0000-4000-8000-000000000001',
             'delivery_uuid': '99000000-0000-4000-8000-000000000002', 'intent_sha256': '3a' * 32}
ATTEMPT = '99000000-0000-4000-8000-000000000003'


class AuthorityRecoveryOutcomeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if (LOCK['profile'] != 'octatrace-authority-recovery-outcome' or LOCK['version'] != 1 or
                LOCK['source_repository'] != 'octatrace-firmware' or
                LOCK['path'] not in {'contracts/authority-recovery-outcome', 'vendor/authority-recovery-outcome'} or
                CONTRACT.is_symlink()):
            raise ValueError('Invalid recovery outcome contract lock')
        if set(LOCK['files']) != {'reference.py', 'observation.schema.json'}:
            raise ValueError('Unexpected recovery outcome contract files')
        if hashlib.sha256(Path(__file__).read_bytes()).hexdigest() != LOCK['test_sha256']:
            raise ValueError('Recovery outcome test pin mismatch')
        for name, digest in LOCK['files'].items():
            path = CONTRACT / name
            if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(f'Recovery outcome contract pin mismatch for {name}')
        cls.assess = staticmethod(runpy.run_path(str(CONTRACT / 'reference.py'))['assess'])

    def observation(self, result, position, role='Core'):
        operation = {**OPERATION, 'role': role}
        return {
            'v': 1, 'operation': operation, 'attempt_uuid': ATTEMPT,
            'worker': {'operation': dict(operation), 'attempt_uuid': ATTEMPT, 'result': result} if result else None,
            'inspection': {'operation': dict(operation), 'position': position} if position else None,
        }

    def test_verified_install_and_lost_reply_reopening(self):
        for role in ('Link', 'Core'):
            for result, position in [('installed', None), ('installed', 'complete'),
                                     (None, 'complete'), ('unchanged', 'complete')]:
                with self.subTest(role=role, result=result, position=position):
                    self.assertEqual(self.assess(self.observation(result, position, role)), ('installed', 'done'))
        self.assertEqual(self.assess(self.observation('unchanged', None)), ('unsafe_or_unknown', 'recheck'))

    def test_known_interruption_and_assistance(self):
        for position in ('unchanged_base', 'report_pending', 'matching_pending'):
            with self.subTest(position=position):
                self.assertEqual(self.assess(self.observation(None, position)), ('assistance_required', 'recheck'))
        for result, position, action in [('interrupted', 'matching_pending', 'recheck'),
                                         ('interrupted', None, 'recheck'),
                                         ('assistance_required', 'matching_pending', 'review'),
                                         ('full', 'unchanged_base', 'review')]:
            with self.subTest(result=result, position=position):
                self.assertEqual(self.assess(self.observation(result, position)), ('assistance_required', action))

    def test_review_unavailability_and_refused_attempts(self):
        for result, position, action in [(None, None, 'recheck'), (None, 'unavailable', 'recheck'),
                                         ('installed', 'unavailable', 'recheck'),
                                         ('installed', 'matching_pending', 'review'),
                                         ('installed', 'review', 'review'),
                                         ('recovery_required', 'matching_pending', 'review'),
                                         ('recovery_required', 'review', 'review'),
                                         ('rejected', None, 'review')]:
            with self.subTest(result=result, position=position):
                self.assertEqual(self.assess(self.observation(result, position)), ('unsafe_or_unknown', action))
        self.assertEqual(self.assess(self.observation('rejected', 'unchanged_base')),
                         ('assistance_required', 'recheck'))

    def test_another_device_attempt_delivery_or_intent_cannot_supply_evidence(self):
        for source in ('worker', 'inspection'):
            for field, foreign in {'role': 'Link', 'target_uuid': ATTEMPT, 'delivery_uuid': ATTEMPT,
                                   'intent_sha256': '4b' * 32}.items():
                observation = self.observation('installed', 'complete')
                observation[source]['operation'] = {**observation[source]['operation'], field: foreign}
                with self.subTest(source=source, field=field):
                    self.assertEqual(self.assess(observation), ('unsafe_or_unknown', 'review'))
        observation = self.observation('installed', 'complete')
        observation['worker']['attempt_uuid'] = OPERATION['delivery_uuid']
        self.assertEqual(self.assess(observation), ('unsafe_or_unknown', 'review'))

    def test_unsupported_or_untrusted_shapes_fail_closed(self):
        observation = self.observation('installed', 'complete')
        for changed in [None, {}, {**observation, 'v': 2}, {**observation, 'v': True},
                        {**observation, 'retry_allowed': True},
                        {**observation, 'inspection': {**observation['inspection'], 'position': 'pending'}},
                        {**observation, 'worker': {**observation['worker'], 'result': 0}},
                        {**observation, 'operation': {**OPERATION, 'intent_sha256': '0' * 64}}]:
            self.assertEqual(self.assess(changed), ('unsafe_or_unknown', 'review'))

    def test_all_revision_1_outcome_pairs_supply_guidance_only(self):
        schema = json.loads((CONTRACT / 'observation.schema.json').read_text())
        results = [None, *schema['properties']['worker']['properties']['result']['enum']]
        positions = [None, *schema['properties']['inspection']['properties']['position']['enum']]
        allowed = {('installed', 'done'), ('assistance_required', 'recheck'), ('assistance_required', 'review'),
                   ('unsafe_or_unknown', 'recheck'), ('unsafe_or_unknown', 'review')}
        observed = {self.assess(self.observation(result, position)) for result in results for position in positions}
        self.assertEqual(observed, allowed)


if __name__ == '__main__':
    unittest.main()

import importlib.util
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ADAPTER = Path(__file__).resolve().parents[2] / 'assets/bench/factory_authority_reconciliation.py'
spec = importlib.util.spec_from_file_location('factory_authority_reconciliation', ADAPTER)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)


class FactoryAuthorityReconciliationTest(unittest.TestCase):
    def inspect(self, classification, state, statuses):
        client = SimpleNamespace(client=SimpleNamespace(validator=object()), request=Mock(side_effect=statuses))
        original = client.client.validator

        def scans(_client, _selection, emit):
            for index in (1, 2):
                emit({'scan': index, 'frame': {'state': state}})
            return {'classification': classification}

        modules = {'authority_inspection': SimpleNamespace(run=scans),
                   'first_setup': SimpleNamespace(IDLE=0, validate_frame=object())}
        with patch.dict(sys.modules, modules):
            try:
                return adapter.inspect(client, {'role': 'Core'}, lambda _row: None)
            finally:
                self.assertIs(client.client.validator, original)
                for request in client.request.call_args_list:
                    self.assertEqual(request.args, ('first-setup-status',))

    def test_only_existing_authority_receives_the_additional_check(self):
        self.assertEqual(self.inspect('blank', 2, []), {'classification': 'blank'})
        self.assertEqual(self.inspect('review', 6, []), {'classification': 'review'})

    def test_stable_verified_empty_peer_and_authority_digests_are_required(self):
        ready = {'phase': 0, 'peer_digest': '1' * 64, 'journal_digest': '2' * 64}
        self.assertTrue(self.inspect('existing', 3, [ready, ready])['initialized_empty'])
        for changed in ({'phase': 2}, {'peer_digest': '0' * 64},
                        {'journal_digest': '0' * 64}, {'journal_digest': '3' * 64}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.inspect('existing', 3, [ready, {**ready, **changed}])

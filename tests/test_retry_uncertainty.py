import unittest

from pkcs11_session_validator.errors import OperationUncertain
from pkcs11_session_validator.faults import FaultPlan
from pkcs11_session_validator.guard import Pkcs11Guard
from pkcs11_session_validator.models import KeyPurpose


class RetryUncertaintyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = Pkcs11Guard()
        self.guard.bootstrap_cluster()
        self.key = self.guard.create_key(
            tenant_id="tenant", label="sign", purpose=KeyPurpose.SIGN,
            material=b"retry-key-material-012345678901234567890",
        )
        self.session = self.guard.open_session(worker_id="retry-worker", tenant_id="tenant")
        self.guard.login(self.session.session_id)
        self.handle = self.guard.open_handle(
            self.session.session_id, key_version_id=self.key.key_version_id
        )

    def test_timeout_after_execution_returns_uncertain_on_every_retry(self) -> None:
        with self.assertRaises(OperationUncertain):
            self.guard.sign(
                self.session.session_id, self.handle, b"payload",
                request_id="req-uncertain",
                faults=FaultPlan.timeout_after_execution_once(),
            )
        with self.assertRaises(OperationUncertain) as context:
            self.guard.sign(
                self.session.session_id, self.handle, b"payload",
                request_id="req-uncertain",
            )
        self.assertEqual(context.exception.reason, "timeout_after_execution")
        entry = self.guard.journal_entry("tenant", "req-uncertain")
        self.assertEqual(entry.status.value, "uncertain")

    def test_committed_response_loss_replays_same_version_after_failover(self) -> None:
        with self.assertRaises(OperationUncertain):
            self.guard.sign(
                self.session.session_id, self.handle, b"same-payload",
                request_id="req-lost",
                faults=FaultPlan.response_loss_once(),
            )
        new_key, old_key = self.guard.rotate_label(
            tenant_id="tenant", label="sign", purpose=KeyPurpose.SIGN,
            material=b"retry-v2-material-012345678901234567890",
            revoke_previous=True,
        )
        self.guard.failover_token(reason="retry-failover")

        replay = self.guard.sign(
            self.session.session_id, self.handle, b"same-payload",
            request_id="req-lost",
        )
        self.assertTrue(replay.replayed)
        self.assertEqual(replay.key_version_id, self.key.key_version_id)
        self.assertEqual(replay.generation, 1)
        self.assertNotEqual(new_key.key_version_id, old_key.key_version_id)

        new_session = self.guard.open_session(worker_id="new", tenant_id="tenant")
        self.guard.login(new_session.session_id)
        new_handle = self.guard.open_handle(
            new_session.session_id, label="sign", purpose=KeyPurpose.SIGN
        )
        current = self.guard.sign(new_session.session_id, new_handle, b"same-payload")
        self.assertEqual(current.key_version_id, new_key.key_version_id)
        self.assertNotEqual(current.output, replay.output)

    def test_timeout_before_dispatch_allows_safe_retry(self) -> None:
        with self.assertRaises(OperationUncertain) as context:
            self.guard.sign(
                self.session.session_id, self.handle, b"payload",
                request_id="req-before",
                faults=FaultPlan.before_dispatch_once(),
            )
        self.assertEqual(context.exception.reason, "timeout_before_dispatch")
        result = self.guard.sign(
            self.session.session_id, self.handle, b"payload",
            request_id="req-before",
        )
        self.assertFalse(result.replayed)
        self.assertEqual(result.key_version_id, self.key.key_version_id)


if __name__ == "__main__":
    unittest.main()

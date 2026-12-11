import unittest

from pkcs11_session_validator.errors import (
    NotLoggedInError,
    OperationUncertain,
    SessionFencedError,
    StaleGenerationError,
)
from pkcs11_session_validator.guard import Pkcs11Guard
from pkcs11_session_validator.models import KeyPurpose, SessionState


class GenerationFencingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = Pkcs11Guard()
        self.guard.bootstrap_cluster()
        self.key = self.guard.create_key(
            tenant_id="acme", label="sign", purpose=KeyPurpose.SIGN,
            material=b"generation-test-key-material-0123456789",
        )
        self.session = self.guard.open_session(worker_id="worker-1", tenant_id="acme")
        self.login = self.guard.login(self.session.session_id)
        self.handle = self.guard.open_handle(
            self.session.session_id, key_version_id=self.key.key_version_id
        )

    def test_session_requires_active_login(self) -> None:
        bare = self.guard.open_session(worker_id="bare", tenant_id="acme")
        with self.assertRaises(NotLoggedInError):
            self.guard.sign(bare.session_id, self.handle, b"x")

    def test_reset_fences_stale_session_even_when_local_flag_still_logged_in(self) -> None:
        before = self.guard.sign(self.session.session_id, self.handle, b"ok")
        self.assertEqual(before.generation, 1)
        report = self.guard.reset_token(reason="token-reset-test")

        self.assertLessEqual(report.duration_ms, 3000)
        self.assertEqual(report.new_generation, 2)
        self.assertTrue(self.session.logged_in)
        self.assertEqual(self.session.state, SessionState.FENCED)
        self.assertEqual(self.login.state.value, "invalid")

        with self.assertRaises((SessionFencedError, StaleGenerationError)):
            self.guard.sign(self.session.session_id, self.handle, b"after-reset")
        with self.assertRaises((SessionFencedError, StaleGenerationError)):
            self.guard.destroy_object(self.session.session_id, self.handle)

    def test_failover_moves_epoch_and_allows_new_session_on_standby(self) -> None:
        report = self.guard.failover_token(reason="failover-test")
        self.assertEqual(report.new_device_id, "device-standby")
        self.assertEqual(report.fenced_sessions, 1)
        self.assertEqual(report.fenced_handles, 1)

        new_session = self.guard.open_session(worker_id="worker-2", tenant_id="acme")
        self.guard.login(new_session.session_id)
        new_handle = self.guard.open_handle(
            new_session.session_id, label="sign", purpose=KeyPurpose.SIGN
        )
        result = self.guard.sign(new_session.session_id, new_handle, b"recovered")
        self.assertEqual(result.generation, 2)
        self.assertEqual(result.device_id, "device-standby")
        self.assertEqual(result.key_version_id, self.key.key_version_id)

    def test_independent_token_is_not_fenced_by_primary_failover(self) -> None:
        other_key = self.guard.create_key(
            tenant_id="globex", label="other", purpose=KeyPurpose.SIGN,
            material=b"independent-key-material-01234567890",
            token_id="hsm-other", device_ids=("device-other",),
        )
        other_session = self.guard.open_session(
            worker_id="other-worker", tenant_id="globex", token_id="hsm-other"
        )
        self.guard.login(other_session.session_id)
        other_handle = self.guard.open_handle(
            other_session.session_id, key_version_id=other_key.key_version_id
        )
        self.guard.failover_token("hsm-token-01", "device-standby")
        result = self.guard.sign(other_session.session_id, other_handle, b"still-up")
        self.assertEqual(result.generation, 1)
        self.assertEqual(result.device_id, "device-other")


if __name__ == "__main__":
    unittest.main()

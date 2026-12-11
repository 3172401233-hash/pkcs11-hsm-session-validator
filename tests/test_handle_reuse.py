import unittest

from pkcs11_session_validator.errors import HandleReusedError
from pkcs11_session_validator.guard import Pkcs11Guard
from pkcs11_session_validator.models import KeyPurpose


class HandleReuseTests(unittest.TestCase):
    def test_reused_numeric_handle_keeps_new_tenant_isolated(self) -> None:
        guard = Pkcs11Guard()
        guard.bootstrap_cluster()

        acme_key = guard.create_key(
            tenant_id="acme", label="old", purpose=KeyPurpose.SIGN,
            material=b"acme-handle-key-material-0123456789",
        )
        acme_session = guard.open_session(worker_id="old-worker", tenant_id="acme")
        guard.login(acme_session.session_id)
        old_handle = guard.open_handle(
            acme_session.session_id, key_version_id=acme_key.key_version_id
        )
        self.assertEqual(old_handle.value, 1)
        old_signature = guard.sign(
            acme_session.session_id, old_handle, b"old-object"
        ).output

        # The old object is destroyed through the exact current ticket.
        destroyed = guard.destroy_object(acme_session.session_id, old_handle)
        self.assertTrue(destroyed["destroyed"])

        beta_session = guard.open_session(worker_id="new-tenant-worker", tenant_id="beta")
        guard.login(beta_session.session_id)
        beta_key = guard.create_key(
            tenant_id="beta", label="reused", purpose=KeyPurpose.SIGN,
            material=b"beta-handle-key-material-01234567890",
        )
        new_handle = guard.open_handle(
            beta_session.session_id, key_version_id=beta_key.key_version_id
        )
        self.assertEqual(new_handle.value, old_handle.value)
        self.assertNotEqual(new_handle.incarnation, old_handle.incarnation)

        with self.assertRaises(HandleReusedError):
            guard.resolve_handle(old_handle)
        with self.assertRaises(HandleReusedError):
            guard.sign(acme_session.session_id, old_handle, b"stale")
        with self.assertRaises(HandleReusedError):
            guard.destroy_object(acme_session.session_id, old_handle)

        beta_result = guard.sign(beta_session.session_id, new_handle, b"new-object")
        self.assertNotEqual(beta_result.output, old_signature)
        self.assertEqual(
            guard.get_key(beta_key.key_version_id).state.value, "active"
        )


if __name__ == "__main__":
    unittest.main()

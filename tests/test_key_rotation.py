import unittest

from pkcs11_session_validator.errors import KeyRevokedError, KeyVersionNotCurrentError
from pkcs11_session_validator.guard import Pkcs11Guard
from pkcs11_session_validator.models import KeyPurpose


class KeyRotationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.guard = Pkcs11Guard()
        self.guard.bootstrap_cluster()
        self.key = self.guard.create_key(
            tenant_id="tenant", label="sign", purpose=KeyPurpose.SIGN,
            material=b"v1-material-0123456789012345678901234567890",
        )
        self.session = self.guard.open_session(worker_id="w", tenant_id="tenant")
        self.guard.login(self.session.session_id)
        self.handle = self.guard.open_handle(
            self.session.session_id, key_version_id=self.key.key_version_id
        )

    def test_label_rotation_pins_new_version_for_label_lookup(self) -> None:
        new_key, old_key = self.guard.rotate_label(
            tenant_id="tenant", label="sign", purpose=KeyPurpose.SIGN,
            material=b"v2-material-0123456789012345678901234567890",
        )
        current = self.guard.current_label_key("tenant", "sign", KeyPurpose.SIGN)
        self.assertEqual(current.key_version_id, new_key.key_version_id)
        self.assertEqual(old_key.state.value, "rotated")

        new_handle = self.guard.open_handle(
            self.session.session_id, label="sign", purpose=KeyPurpose.SIGN
        )
        result = self.guard.sign(self.session.session_id, new_handle, b"rotate")
        self.assertEqual(result.key_version_id, new_key.key_version_id)

        with self.assertRaises(KeyVersionNotCurrentError):
            self.guard.sign(self.session.session_id, self.handle, b"old-handle")

    def test_revoked_version_cannot_be_used_by_old_handle(self) -> None:
        self.guard.revoke_key_version(self.key.key_version_id)
        with self.assertRaises(KeyRevokedError):
            self.guard.sign(self.session.session_id, self.handle, b"revoked")
        with self.assertRaises(KeyRevokedError):
            self.guard.destroy_object(self.session.session_id, self.handle)

    def test_purpose_mismatch_is_rejected(self) -> None:
        decrypt_key = self.guard.create_key(
            tenant_id="tenant", label="data", purpose=KeyPurpose.DECRYPT,
            material=b"decrypt-material-012345678901234567890123456789",
        )
        decrypt_handle = self.guard.open_handle(
            self.session.session_id, key_version_id=decrypt_key.key_version_id
        )
        with self.assertRaises(Exception):
            self.guard.sign(self.session.session_id, decrypt_handle, b"wrong-purpose")


if __name__ == "__main__":
    unittest.main()

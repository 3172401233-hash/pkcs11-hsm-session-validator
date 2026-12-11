import unittest

from pkcs11_session_validator.crypto import SimCrypto
from pkcs11_session_validator.errors import OperationFencedError
from pkcs11_session_validator.guard import Pkcs11Guard
from pkcs11_session_validator.models import KeyPurpose, OperationState


class MultipartTests(unittest.TestCase):
    def test_sign_multipart_matches_one_shot_and_cannot_cross_failover(self) -> None:
        guard = Pkcs11Guard()
        guard.bootstrap_cluster()
        key = guard.create_key(
            tenant_id="t", label="sign", purpose=KeyPurpose.SIGN,
            material=b"multipart-sign-material-0123456789",
        )
        session = guard.open_session(worker_id="w", tenant_id="t")
        guard.login(session.session_id)
        handle = guard.open_handle(session.session_id, key_version_id=key.key_version_id)

        operation = guard.begin_multipart(session.session_id, handle, "sign")
        guard.update_multipart(operation.operation_id, b"hello ")
        guard.update_multipart(operation.operation_id, b"world")
        result = guard.finalize_multipart(operation.operation_id)
        expected = SimCrypto.sign(key.material, b"hello world")
        self.assertEqual(result.output, expected)

        old_operation = guard.begin_multipart(session.session_id, handle, "sign")
        guard.update_multipart(old_operation.operation_id, b"before-switch")
        guard.failover_token(reason="multipart-failover")
        with self.assertRaises(OperationFencedError):
            guard.update_multipart(old_operation.operation_id, b"after-switch")
        with self.assertRaises(OperationFencedError):
            guard.finalize_multipart(old_operation.operation_id)

    def test_encrypt_multipart_assembles_to_decryptable_blob(self) -> None:
        guard = Pkcs11Guard()
        guard.bootstrap_cluster()
        material = b"multipart-encrypt-material-012345678"
        encrypt_key = guard.create_key(
            tenant_id="t", label="encrypt", purpose=KeyPurpose.ENCRYPT,
            material=material,
        )
        decrypt_key = guard.create_key(
            tenant_id="t", label="decrypt", purpose=KeyPurpose.DECRYPT,
            material=material,
        )
        session = guard.open_session(worker_id="w", tenant_id="t")
        guard.login(session.session_id)
        encrypt_handle = guard.open_handle(
            session.session_id, key_version_id=encrypt_key.key_version_id
        )
        decrypt_handle = guard.open_handle(
            session.session_id, key_version_id=decrypt_key.key_version_id
        )
        nonce = b"0123456789abcdef"
        operation = guard.begin_multipart(
            session.session_id, encrypt_handle, "encrypt", nonce=nonce
        )
        ciphertext_parts = [
            guard.update_multipart(operation.operation_id, b"secret-"),
            guard.update_multipart(operation.operation_id, b"message"),
        ]
        final_result = guard.finalize_multipart(operation.operation_id)
        tag = final_result.output[len(nonce):]
        blob = nonce + b"".join(ciphertext_parts) + tag
        decrypted = guard.decrypt(session.session_id, decrypt_handle, blob)
        self.assertEqual(decrypted.output, b"secret-message")

    def test_interrupted_encryption_keeps_partial_output_but_never_completes(self) -> None:
        guard = Pkcs11Guard()
        guard.bootstrap_cluster()
        key = guard.create_key(
            tenant_id="t", label="encrypt", purpose=KeyPurpose.ENCRYPT,
            material=b"interrupted-encrypt-material-0123456789",
        )
        session = guard.open_session(worker_id="w", tenant_id="t")
        guard.login(session.session_id)
        handle = guard.open_handle(session.session_id, key_version_id=key.key_version_id)
        operation = guard.begin_multipart(
            session.session_id, handle, "encrypt",
            nonce=b"0123456789abcdef",
        )
        first_chunk = guard.update_multipart(operation.operation_id, b"part-")
        self.assertEqual(len(first_chunk), len(b"part-"))

        guard.failover_token(reason="interrupt-encryption")
        with self.assertRaises(OperationFencedError):
            guard.update_multipart(operation.operation_id, b"second")
        with self.assertRaises(OperationFencedError):
            guard.finalize_multipart(operation.operation_id)
        self.assertEqual(operation.state, OperationState.FENCED)


if __name__ == "__main__":
    unittest.main()

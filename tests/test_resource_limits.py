import unittest

from pkcs11_session_validator.errors import ResourceLimitExceeded
from pkcs11_session_validator.guard import Pkcs11Guard
from pkcs11_session_validator.limits import ResourceLimits
from pkcs11_session_validator.models import KeyPurpose


class ResourceLimitWiringTests(unittest.TestCase):
    def test_every_long_lived_registry_has_a_hard_entry_cap(self) -> None:
        limits = ResourceLimits()
        guard = Pkcs11Guard(limits)
        stats = guard.memory_stats()
        registries = {item["name"]: item for item in stats["registries"]}
        expected = {
            "token_epochs": limits.max_token_epochs,
            "devices": limits.max_devices,
            "sessions": limits.max_sessions,
            "login_contexts": limits.max_login_contexts,
            "object_handles": limits.max_handles,
            "key_versions": limits.max_key_versions,
            "label_bindings": limits.max_label_bindings,
            "waiting_operations": limits.max_waiting_operations,
            "idempotency_records": limits.max_idempotency_records,
        }
        for name, cap in expected.items():
            self.assertIn(name, registries)
            self.assertEqual(registries[name]["max_entries"], cap, name)
        self.assertEqual(stats["audit_capacity"], limits.max_audit_events)
        self.assertTrue(stats["within_entry_limits"])

    def test_one_shot_payload_size_is_bounded(self) -> None:
        guard = Pkcs11Guard(ResourceLimits(max_payload_bytes=16))
        guard.bootstrap_cluster()
        key = guard.create_key(
            tenant_id="budget", label="sign", purpose=KeyPurpose.SIGN,
            material=b"payload-budget-key-material-0123456789",
        )
        session = guard.open_session(worker_id="budget", tenant_id="budget")
        guard.login(session.session_id)
        handle = guard.open_handle(session.session_id, key_version_id=key.key_version_id)
        with self.assertRaises(ResourceLimitExceeded):
            guard.sign(session.session_id, handle, b"x" * 17)
        result = guard.sign(session.session_id, handle, b"x" * 16)
        self.assertEqual(len(result.output), 32)


if __name__ == "__main__":
    unittest.main()

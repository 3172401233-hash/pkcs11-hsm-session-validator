import unittest

from pkcs11_session_validator.bounded import BoundedRegistry
from pkcs11_session_validator.errors import ResourceLimitExceeded
from pkcs11_session_validator.limits import ResourceLimits


class BoundedRegistryTests(unittest.TestCase):
    def test_entry_limit_is_hard(self) -> None:
        registry = BoundedRegistry("items", max_entries=2)
        registry.put("a", 1)
        registry.put("b", 2)
        with self.assertRaises(ResourceLimitExceeded):
            registry.put("c", 3)
        self.assertEqual(len(registry), 2)

    def test_byte_limit_and_replacement_accounting(self) -> None:
        registry = BoundedRegistry(
            "bytes", max_entries=10, max_bytes=10,
            size_fn=lambda key, value: len(value),
        )
        registry.put("a", b"abcd")
        self.assertEqual(registry.estimated_bytes(), 4)
        registry.put("a", b"abcdef", replace=True)
        self.assertEqual(registry.estimated_bytes(), 6)
        with self.assertRaises(ResourceLimitExceeded):
            registry.put("b", b"123456")
        registry.discard("a")
        self.assertEqual(registry.estimated_bytes(), 0)

    def test_limits_reject_invalid_values(self) -> None:
        with self.assertRaises(ValueError):
            ResourceLimits(max_sessions=0)
        with self.assertRaises(ValueError):
            ResourceLimits(switch_deadline_seconds=0)


if __name__ == "__main__":
    unittest.main()

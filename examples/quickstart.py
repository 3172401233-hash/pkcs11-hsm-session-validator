#!/usr/bin/env python3
"""Minimal end-to-end example for the PKCS#11 generation guard."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pkcs11_session_validator import FailoverCoordinator, KeyPurpose, Pkcs11Guard


def main() -> int:
    guard = Pkcs11Guard()
    guard.bootstrap_cluster()

    key = guard.create_key(
        tenant_id="acme",
        label="payment-sign",
        purpose=KeyPurpose.SIGN,
        material=b"example-key-material-012345678901234567890",
    )
    session = guard.open_session(worker_id="worker-1", tenant_id="acme")
    guard.login(session.session_id, principal="acme-operator")
    handle = guard.open_handle(
        session.session_id, key_version_id=key.key_version_id
    )

    first = guard.sign(session.session_id, handle, b"transfer-001")
    print("first:", first.generation, first.key_version_id, first.output.hex()[:32])

    guard.rotate_label(
        tenant_id="acme",
        label="payment-sign",
        purpose=KeyPurpose.SIGN,
        material=b"example-v2-material-012345678901234567890",
        revoke_previous=True,
    )
    switch = FailoverCoordinator(guard).switch_to_standby()
    print("switch:", switch.duration_ms, "ms", "gen", switch.new_generation)

    try:
        guard.sign(session.session_id, handle, b"stale-call")
    except Exception as exc:
        print("stale call rejected:", type(exc).__name__, getattr(exc, "code", ""))

    new_session = guard.open_session(worker_id="worker-2", tenant_id="acme")
    guard.login(new_session.session_id)
    new_handle = guard.open_handle(
        new_session.session_id, label="payment-sign", purpose=KeyPurpose.SIGN
    )
    recovered = guard.sign(new_session.session_id, new_handle, b"transfer-001")
    print("recovered:", recovered.generation, recovered.device_id,
          recovered.key_version_id, recovered.output.hex()[:32])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

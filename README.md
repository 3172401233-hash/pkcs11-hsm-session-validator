# pkcs11-hsm-session-validator

A zero-dependency Python reference guard for shared PKCS#11 sessions and key
handles during simultaneous HSM token reset, key-label rotation, and
primary/standby failover.

The project is a deterministic HSM gateway/validator, not a native PKCS#11
driver. It models the exact ownership boundary that a worker pool must enforce
before calling `C_Sign`, `C_Decrypt`, `C_WrapKey`, `C_DestroyObject`, or
multipart operation updates.

## Safety Contract

Every accepted cryptographic or object-management call is bound to exactly one:

- token generation / failover epoch;
- active session and login context;
- tenant;
- key label plus immutable key version;
- key purpose;
- handle allocation incarnation.

The following failures are rejected at the guard boundary:

- A session whose local PKCS#11 flag still says “logged in” after reset,
  revocation, or device switch.
- A stale token generation using an old session, handle, login context, or
  multipart lease.
- A revoked or rotated-out signing/wrapping key.
- A numeric `CK_OBJECT_HANDLE` value reused by another tenant after the old
  object/handle slot was recycled.
- An old worker’s stale destroy ticket deleting the new tenant’s reused object.
- A multipart operation continued after a generation fence or across two key
  versions.
- A timeout retry that resolves a different key version and returns two
  successful results.
- A lost/unknown outcome being reported as success. Such calls raise
  `OperationUncertain`; retries with the same idempotency key either replay the
  pinned receipt or remain uncertain.

Unaffected tenants on an independent token/device continue to receive service
while the affected token fails over.

## Run Checks

```bash
bash run_checks.sh
```

This compiles the package, runs 21 `unittest` cases, executes the full
acceptance gates, writes `artifacts/acceptance-report.json`, and runs the demo.

Other direct commands:

```bash
python3 -m unittest discover -s tests -v
python3 -m pkcs11_session_validator acceptance --output artifacts/acceptance-report.json
python3 -m pkcs11_session_validator acceptance --quick
python3 -m pkcs11_session_validator demo
python3 examples/quickstart.py
```

No third-party Python packages are required. Python 3.11+ is used because the
models use `enum.StrEnum`; the execution image here is Python 3.14.

## Architecture

```text
pkcs11_session_validator/
  errors.py          Typed rejection and uncertain-outcome errors
  limits.py         Hard session/handle/operation/key/login/memory budgets
  bounded.py        Thread-safe map with entry and byte accounting
  clock.py          Monotonic and deterministic fake clocks
  crypto.py         Deterministic HMAC signing and authenticated stream simulation
  models.py         Epoch, device, session, login, HandleRef, KeyVersion, lease, receipt
  concurrency.py    Reader/writer lock that linearizes topology changes
  faults.py         Timeout/response-loss injection
  guard.py          Authoritative Pkcs11Guard and idempotency journal
  failover.py       FailoverCoordinator with the 3-second deadline
  benchmark.py      Throughput and P99 SLO benchmark
  scenario.py       Combined chaos scenario and resource-cap checks
  acceptance.py     Aggregates all gates and JSON report
  cli.py            Command-line interface
tests/              Regression tests and combined scenario tests
examples/           Runnable quickstart
run_checks.sh       Full local verification entry point
```

### Fencing sequence

`Pkcs11Guard.rotate_label(..., revoke_previous=True)` creates the next key
version and marks the previous one revoked. `FailoverCoordinator.switch_to_standby()`
takes the exclusive operation lock, advances the token generation, marks the
old epoch fenced, invalidates old login contexts, removes/fences old handle
bindings, resets the per-token numeric handle allocator, fences active
multipart leases, and replicates key-version device placement to the standby.

Normal crypto calls hold a shared read lease for authorization and execution.
Topology changes and destruction hold the exclusive write lease, so a switch
cannot interleave with an in-flight call or let a multipart update hop to a new
key.

### Handle reuse

Callers receive a `HandleRef`, not only a raw integer:

```python
@dataclass(frozen=True)
class HandleRef:
    value: int             # PKCS#11 CK_OBJECT_HANDLE numeric value
    incarnation: int       # Guard-owned allocation identity
    token_id: str
    tenant_id: str
    key_version_id: str
    label: str
    purpose: KeyPurpose
    session_id: str
    generation: int
    device_id: str
```

When a numeric handle is recycled, the allocator may return the same `value`,
but the new binding has a new `incarnation` and current tenant/key ownership.
The old ticket fails `HandleReusedError` before any backend delete is issued.
Raw integer handles alone are not safe authorization tokens after reuse.

### Idempotency and uncertainty

One-shot calls may pass `request_id`. The journal stores:

- `in_flight` claims;
- immutable completed receipts pinned to tenant, key version, generation,
  device, and session;
- `uncertain` outcomes after execution/response loss before commit;
- failed/pre-dispatch claims that can be discarded for a safe retry.

A completed response-loss retry replays the original bytes and version even
after rotation/failover. An uncertain call is never silently executed again
under the current label version.

## API Example

```python
from pkcs11_session_validator import KeyPurpose, Pkcs11Guard
from pkcs11_session_validator.faults import FaultPlan

guard = Pkcs11Guard()
guard.bootstrap_cluster()

key = guard.create_key(
    tenant_id="acme",
    label="payment-sign",
    purpose=KeyPurpose.SIGN,
    material=b"example-key-material-012345678901234567890",
)
session = guard.open_session(worker_id="worker-1", tenant_id="acme")
guard.login(session.session_id)
handle = guard.open_handle(
    session.session_id, key_version_id=key.key_version_id
)

result = guard.sign(
    session.session_id,
    handle,
    b"transfer-001",
    request_id="transfer-001-idempotency-key",
)
print(result.generation, result.key_version_id, result.output.hex())

# Simulate a response lost after HSM execution but before journal commit.
try:
    guard.sign(
        session.session_id, handle, b"timeout-payload",
        request_id="transfer-timeout-001",
        faults=FaultPlan.timeout_after_execution_once(),
    )
except Exception as exc:
    print(type(exc).__name__, exc.code)  # OperationUncertain / operation_uncertain
```

For multipart signing:

```python
operation = guard.begin_multipart(session.session_id, handle, "sign")
guard.update_multipart(operation.operation_id, b"payment-")
guard.update_multipart(operation.operation_id, b"transfer")
final = guard.finalize_multipart(operation.operation_id)
```

If a failover occurs between updates, the next update or final raises
`OperationFencedError`; the client must open a new generation/session/handle
and start a fresh operation.

## Resource Limits

`ResourceLimits` gives every long-lived structure a positive entry cap and
registries also account estimated bytes:

| Resource | Default cap |
| --- | ---: |
| Tokens | 16 |
| Devices | 32 |
| Token epochs | 512 |
| Sessions | 256 |
| Login contexts | 256 |
| Object handles | 512 |
| Key versions | 256 |
| Label bindings | 256 |
| Active/waiting multipart operations | 256 |
| Idempotency records | 1024 |
| Audit ring events | 2048 |
| Single payload | 1 MiB |
| Multipart cumulative bytes | 16 MiB |
| Per-registry estimated bytes | 32 MiB |

Overflow raises `ResourceLimitExceeded` instead of growing without bound.
`Pkcs11Guard.memory_stats()` reports counts, estimated bytes, audit capacity,
allocator free slots, active operations, and limit compliance.

## Acceptance Gates

`python3 -m pkcs11_session_validator acceptance` writes a JSON report with:

- 27 combined chaos checks covering the exact incident sequence;
- six bounded-resource checks;
- throughput ratio against an unguarded HSM-call baseline with modeled device
  round-trip latency;
- P99 latency ratio;
- zero guarded benchmark errors.

The required SLO gates are:

```text
failover duration                 <= 3.0 s
guarded/baseline throughput        >= 0.75
guarded/baseline P99               <= 1.15
unaffected tenant operations       0 errors and original generation
all registry counts/bytes          within configured limits
```

A recent local full run with the paired-round benchmark reported the combined
scenario all-pass, failover `0.125 ms`, throughput ratio `0.987`, and P99
ratio `1.033`. These values are machine-load dependent; the JSON report
contains the measured round details.

## Mapping to a Real PKCS#11 Deployment

1. Put `Pkcs11Guard` in the worker-to-HSM proxy or SDK wrapper; never let
   workers call raw `C_*` with cached integers during a generation event.
2. Emit token reset/failover/revocation events into the same guard instance and
   call `reset_token` or `failover_token` before routing new calls.
3. Persist idempotency receipts with a bounded retention policy and a durable
   journal if the process can restart.
4. Use the guard-issued `HandleRef` incarnation when adapting native CK handles.
   For a native driver, maintain a per-process grant/incarnation table and
   revoke grants atomically with topology fencing.
5. Treat `OperationUncertain` as a client-visible ambiguous outcome; use the
   stable idempotency key and do not blindly resolve the current label version.
6. Restart multipart operations after fencing; do not replay old chunks against
   a new key version.

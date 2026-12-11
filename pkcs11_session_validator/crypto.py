"""Deterministic, dependency-free cryptographic simulation.

Real PKCS#11 deployments call a HSM for these primitives.  This module gives
the validator reproducible, key-version-dependent bytes without requiring a
PKCS#11 library or external Python packages.  It is intentionally a test
double, not a production cipher implementation.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from .errors import CryptoVerificationError

DIGEST = hashlib.sha256
TAG_LEN = 32
NONCE_LEN = 16


def _mac(key: bytes, domain: bytes, data: bytes) -> bytes:
    return hmac.new(key, domain + b"\x00" + data, DIGEST).digest()


def xor_keystream(key: bytes, nonce: bytes, data: bytes, offset: int = 0,
                  domain: bytes = b"stream") -> bytes:
    """XOR data with an HMAC-SHA256 counter keystream."""
    result = bytearray()
    written = 0
    while written < len(data):
        absolute = offset + written
        block_index = absolute // TAG_LEN
        block_offset = absolute % TAG_LEN
        block = _mac(key, domain + b"counter", nonce + block_index.to_bytes(8, "big"))
        take = min(TAG_LEN - block_offset, len(data) - written)
        segment = data[written:written + take]
        stream_segment = block[block_offset:block_offset + take]
        result.extend(left ^ right for left, right in zip(segment, stream_segment))
        written += take
    return bytes(result)


@dataclass
class StreamingSigner:
    key: bytes
    domain: bytes = b"sign"

    def __post_init__(self) -> None:
        self._hasher = hmac.new(self.key, self.domain + b"\x00", DIGEST)

    def update(self, chunk: bytes) -> None:
        self._hasher.update(chunk)

    def digest(self) -> bytes:
        return self._hasher.digest()

    def final(self) -> bytes:
        return self.digest()


@dataclass
class StreamingSealer:
    key: bytes
    nonce: bytes
    domain: bytes = b"encrypt"

    def __post_init__(self) -> None:
        self._tag_hasher = hmac.new(
            self.key,
            b"tag\x00" + self.domain + b"\x00" + self.nonce + b"\x00",
            DIGEST,
        )
        self.offset = 0

    def update(self, plaintext: bytes) -> bytes:
        ciphertext = xor_keystream(
            self.key, self.nonce, plaintext, self.offset, self.domain
        )
        self.offset += len(plaintext)
        self._tag_hasher.update(ciphertext)
        return ciphertext

    def final(self) -> bytes:
        return self._tag_hasher.digest()


@dataclass
class StreamingOpener:
    key: bytes
    nonce: bytes
    expected_tag: bytes
    domain: bytes = b"encrypt"

    def __post_init__(self) -> None:
        self._tag_hasher = hmac.new(
            self.key,
            b"tag\x00" + self.domain + b"\x00" + self.nonce + b"\x00",
            DIGEST,
        )
        self.offset = 0

    def update(self, ciphertext: bytes) -> bytes:
        self._tag_hasher.update(ciphertext)
        plaintext = xor_keystream(
            self.key, self.nonce, ciphertext, self.offset, self.domain
        )
        self.offset += len(ciphertext)
        return plaintext

    def final(self) -> None:
        actual = self._tag_hasher.digest()
        if not hmac.compare_digest(actual, self.expected_tag):
            raise CryptoVerificationError("multipart authentication tag mismatch")


class SimCrypto:
    """Stateless cryptographic operations backed by HMAC-SHA256."""

    @staticmethod
    def sign(key: bytes, data: bytes, *, domain: bytes = b"sign") -> bytes:
        return _mac(key, domain, data)

    @staticmethod
    def verify(key: bytes, data: bytes, signature: bytes,
               *, domain: bytes = b"sign") -> bool:
        expected = _mac(key, domain, data)
        return hmac.compare_digest(expected, signature)

    @staticmethod
    def seal(key: bytes, plaintext: bytes, *, nonce: bytes | None = None,
             domain: bytes = b"encrypt") -> bytes:
        if nonce is None:
            nonce = secrets.token_bytes(NONCE_LEN)
        if len(nonce) != NONCE_LEN:
            raise ValueError("nonce must be 16 bytes")
        ciphertext = xor_keystream(key, nonce, plaintext, 0, domain)
        tag = _mac(key, b"tag\x00" + domain + b"\x00" + nonce, ciphertext)
        return nonce + ciphertext + tag

    @staticmethod
    def open(key: bytes, blob: bytes, *, domain: bytes = b"encrypt") -> bytes:
        minimum = NONCE_LEN + TAG_LEN
        if len(blob) < minimum:
            raise CryptoVerificationError("ciphertext blob is too short")
        nonce = blob[:NONCE_LEN]
        tag = blob[-TAG_LEN:]
        ciphertext = blob[NONCE_LEN:-TAG_LEN]
        expected = _mac(key, b"tag\x00" + domain + b"\x00" + nonce, ciphertext)
        if not hmac.compare_digest(expected, tag):
            raise CryptoVerificationError("authentication tag mismatch")
        return xor_keystream(key, nonce, ciphertext, 0, domain)

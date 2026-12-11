"""Thread-safe bounded key/value registry with explicit byte accounting."""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from typing import Generic, TypeVar

from .errors import ResourceLimitExceeded

K = TypeVar("K")
V = TypeVar("V")


class BoundedRegistry(Generic[K, V]):
    """A map whose entry count and estimated memory use have hard limits.

    The registry never grows silently.  Active safety records are not evicted;
    callers must remove completed records or configure a larger budget.
    """

    def __init__(
        self,
        name: str,
        max_entries: int,
        max_bytes: int | None = None,
        size_fn: Callable[[K, V], int] | None = None,
    ) -> None:
        if max_entries <= 0:
            raise ValueError("max_entries must be positive")
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be positive when supplied")
        self.name = name
        self.max_entries = max_entries
        self.max_bytes = max_bytes
        self._size_fn = size_fn or (lambda key, value: len(repr(key)) + len(repr(value)))
        self._data: dict[K, V] = {}
        self._sizes: dict[K, int] = {}
        self._bytes = 0
        self._lock = threading.RLock()

    def put(self, key: K, value: V, *, replace: bool = False) -> V:
        with self._lock:
            old = self._data.get(key)
            if old is not None and not replace:
                raise KeyError(f"{self.name}: duplicate key {key!r}")
            new_size = max(1, int(self._size_fn(key, value)))
            if old is None and len(self._data) >= self.max_entries:
                raise ResourceLimitExceeded(
                    f"{self.name} entry limit reached: {len(self._data)}/"
                    f"{self.max_entries}"
                )
            old_size = self._sizes.get(key, 0)
            projected_bytes = self._bytes - old_size + new_size
            if self.max_bytes is not None and projected_bytes > self.max_bytes:
                raise ResourceLimitExceeded(
                    f"{self.name} byte budget reached: projected="
                    f"{projected_bytes} limit={self.max_bytes}"
                )
            if old is not None:
                self._bytes -= old_size
            self._data[key] = value
            self._sizes[key] = new_size
            self._bytes += new_size
            return value

    def get(self, key: K, default: V | None = None) -> V | None:
        with self._lock:
            return self._data.get(key, default)

    def require(self, key: K) -> V:
        with self._lock:
            try:
                return self._data[key]
            except KeyError as exc:
                raise KeyError(f"{self.name}: missing key {key!r}") from exc

    def pop(self, key: K, default: V | None = None) -> V | None:
        with self._lock:
            value = self._data.pop(key, None)
            size = self._sizes.pop(key, 0)
            if value is not None:
                self._bytes -= size
            return value if value is not None or default is None else default

    def discard(self, key: K) -> bool:
        with self._lock:
            if key not in self._data:
                return False
            self._data.pop(key)
            self._bytes -= self._sizes.pop(key, 0)
            return True

    def clear(self) -> None:
        with self._lock:
            self._data.clear()
            self._sizes.clear()
            self._bytes = 0

    def __contains__(self, key: object) -> bool:
        with self._lock:
            return key in self._data

    def __len__(self) -> int:
        with self._lock:
            return len(self._data)

    def __iter__(self) -> Iterator[K]:
        with self._lock:
            return iter(list(self._data.keys()))

    def keys(self) -> list[K]:
        with self._lock:
            return list(self._data.keys())

    def values(self) -> list[V]:
        with self._lock:
            return list(self._data.values())

    def items(self) -> list[tuple[K, V]]:
        with self._lock:
            return list(self._data.items())

    def estimated_bytes(self) -> int:
        with self._lock:
            return self._bytes

    def stats(self) -> dict[str, int | str | None]:
        with self._lock:
            return {
                "name": self.name,
                "entries": len(self._data),
                "max_entries": self.max_entries,
                "estimated_bytes": self._bytes,
                "max_bytes": self.max_bytes,
            }

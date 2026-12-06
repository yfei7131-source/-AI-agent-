"""Cooperative cancellation protocol and thread-safe token implementation (A01 / IC01-CF-08)."""

from __future__ import annotations

import threading
from typing import Callable, Protocol, runtime_checkable


@runtime_checkable
class CancellationToken(Protocol):
    """Read-only cooperative cancellation protocol checked by AgentRuntime and peer adapters."""

    def is_cancelled(self) -> bool:
        """Return True once cancellation has been requested."""
        ...

    def reason(self) -> str | None:
        """Return machine-readable cancellation reason, or None if not cancelled."""
        ...


class CooperativeCancellationToken:
    """Thread-safe cooperative cancellation token with optional cleanup callback registration.

    Callbacks allow A02/A04 sandbox or tool subprocesses to wire process-group cleanup
    hooks during P05 cross-window integration without coupling A01 to OS process logic.
    """

    def __init__(self) -> None:
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._reason: str | None = None
        self._callbacks: list[Callable[[str], None]] = []

    def cancel(self, reason: str = "USER_CANCELLED") -> None:
        """Idempotently trigger cancellation and notify any registered cleanup hooks."""
        clean_reason = reason.strip() if isinstance(reason, str) and reason.strip() else "USER_CANCELLED"
        callbacks_to_run: list[Callable[[str], None]] = []
        with self._lock:
            if self._event.is_set():
                return
            self._reason = clean_reason
            self._event.set()
            callbacks_to_run = list(self._callbacks)
        for cb in callbacks_to_run:
            try:
                cb(clean_reason)
            except Exception:
                # Cleanup hooks must never mask cancellation state
                pass

    def is_cancelled(self) -> bool:
        return self._event.is_set()

    def reason(self) -> str | None:
        with self._lock:
            return self._reason

    def register_callback(self, callback: Callable[[str], None]) -> None:
        """Register a cleanup hook invoked immediately if already cancelled, or upon cancel()."""
        already_reason: str | None = None
        with self._lock:
            if self._event.is_set():
                already_reason = self._reason or "USER_CANCELLED"
            else:
                self._callbacks.append(callback)
        if already_reason is not None:
            callback(already_reason)


__all__ = ["CancellationToken", "CooperativeCancellationToken"]

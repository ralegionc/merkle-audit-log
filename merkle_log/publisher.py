"""Scheduled Signed Tree Head (STH) publication.

Real transparency logs don't sign a fresh head on every request -- they publish
one on a fixed cadence (an "STH refresh interval") and serve that same head to
everyone until the next tick. Two guarantees follow, and auditors check both:

  * **Fixed cadence** -- a new head appears roughly every ``interval_ms``. An
    auditor knows how stale a head may legitimately be.
  * **Monotonic timestamps** -- successive published heads never move backwards
    in time. A log cannot backdate a head to rewrite when something happened.

The clock is injectable so cadence and monotonicity can be tested deterministically.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

from .crypto import SignedTreeHead


class Publisher:
    def __init__(
        self,
        log,
        interval_ms: int,
        now_fn: Callable[[], int] | None = None,
    ) -> None:
        self._log = log
        self.interval_ms = interval_ms
        self._now = now_fn or (lambda: int(time.time() * 1000))
        self._last: SignedTreeHead | None = None
        self._next_due_ms = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- publishing --------------------------------------------------------- #

    def _publish_locked(self, now: int) -> SignedTreeHead:
        timestamp = now
        if self._last is not None and timestamp <= self._last.timestamp_ms:
            # Clock didn't advance (or went backwards): keep strict monotonicity.
            timestamp = self._last.timestamp_ms + 1
        sth = self._log.signed_tree_head(timestamp_ms=timestamp)
        self._last = sth
        self._next_due_ms = now + self.interval_ms
        return sth

    def publish(self) -> SignedTreeHead:
        """Force-publish a fresh head now (respecting monotonic timestamps)."""
        with self._lock:
            return self._publish_locked(self._now())

    def tick(self) -> SignedTreeHead | None:
        """Publish only if the cadence interval has elapsed; else return None."""
        with self._lock:
            now = self._now()
            if self._last is None or now >= self._next_due_ms:
                return self._publish_locked(now)
            return None

    def current(self) -> SignedTreeHead:
        """The latest published head, publishing an initial one if needed."""
        with self._lock:
            if self._last is None:
                return self._publish_locked(self._now())
            return self._last

    # -- background runner -------------------------------------------------- #

    def start(self, poll_ms: int = 50) -> Publisher:
        """Run a daemon thread that publishes on the configured cadence."""
        if self._thread is not None:
            return self
        self.publish()  # publish an initial head immediately

        def _run() -> None:
            while not self._stop.wait(poll_ms / 1000.0):
                self.tick()

        self._thread = threading.Thread(target=_run, daemon=True, name="sth-publisher")
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None

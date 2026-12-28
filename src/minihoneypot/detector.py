"""Repeated-connection detection and per-IP rate limiting.

Both use the same idea, a **sliding window**: for each source IP we keep
the timestamps of its recent connections and forget anything older than
the window. "How many connections in the last N seconds?" is then just
the number of remembered timestamps.

* :class:`RateLimiter` *enforces*: over the limit, the connection is
  refused before the client is shown anything.
* :class:`RepeatedActivityDetector` *observes*: at the threshold, a
  WARNING event is raised so a human can investigate. Repeated
  connections are suspicious, not proof of malice (a misconfigured
  script, a monitoring probe or a shared NAT address look the same).

Bounded memory
--------------
Both components only need to answer a yes/no question: "is the count in
the window above N?" For that it is enough to remember the **most recent
N timestamps** of each IP (a *saturated* count):

* every timestamp we forget is older than every timestamp we keep, so if
  any kept timestamp has expired, all forgotten ones have expired too and
  the count of kept-and-unexpired timestamps is exact;
* if all kept timestamps are still inside the window, the true count is
  *at least* N, which is all the decision needs.

So the decision is identical to an unbounded counter, while each IP
stores at most ``per_ip_capacity`` timestamps:

* RateLimiter: ``max_connections + 1`` per IP (enough to tell "limit
  reached" from "limit exceeded"; refused attempts are still recorded,
  so a client that keeps hammering stays blocked).
* RepeatedActivityDetector: ``threshold`` per IP.

The number of IPs is capped too (``max_tracked_ips``, default 10,000),
giving a hard upper bound of ``max_tracked_ips * per_ip_capacity``
timestamps per component; see :meth:`RateLimiter.max_stored_timestamps`.
Exact per-IP totals are always available from the event log, which the
reporter counts independently.

LRU eviction in O(1)
--------------------
IPs are kept in an :class:`collections.OrderedDict` ordered by when each
IP was *last seen*: every event moves its IP to the end. Because the
clock is monotonic, the front is always the least recently seen IP, and
IPs whose newest timestamp has left the window (expired IPs) form a
contiguous run at the front. When a new IP arrives and the table is full:

1. expired IPs are popped from the front (each IP is removed at most once
   after being inserted, so this is amortised O(1) per event);
2. if the table is still full, every tracked IP is active and the
   least recently seen one is popped from the front in O(1).

This removes exactly the IPs the previous full-scan implementation
removed, so rate-limit and repeated-activity decisions are identical.

Both classes are thread-safe.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from typing import Callable, Deque, List, Optional

Clock = Callable[[], float]

#: Upper bound on distinct IPs tracked at once by each component.
DEFAULT_MAX_TRACKED_IPS = 10000


class _SlidingWindowCounter:
    """Per-key timestamps within a window, at most ``capacity`` per key.

    Not thread-safe on its own; callers hold a lock. Counts returned are
    exact up to ``capacity`` and saturate there (a lower bound).

    Invariant: ``_events`` is ordered by each key's last ``add()`` time,
    oldest first (``add`` moves the key to the end; ``count`` does not).
    """

    def __init__(self, window_seconds: float, max_keys: int, capacity: int) -> None:
        if capacity < 1:
            raise ValueError("capacity must be at least 1")
        self.window = float(window_seconds)
        self.max_keys = int(max_keys)
        self.capacity = int(capacity)
        self._events: "OrderedDict[str, Deque[float]]" = OrderedDict()

    def _is_stale(self, q: Deque[float], cutoff: float) -> bool:
        return not q or q[-1] <= cutoff

    def _expire(self, key: str, now: float) -> Deque[float]:
        q = self._events.get(key)
        if q is None:
            # maxlen makes append() drop the oldest timestamp automatically.
            q = deque(maxlen=self.capacity)
            self._events[key] = q
        cutoff = now - self.window
        while q and q[0] <= cutoff:
            q.popleft()
        return q

    def count(self, key: str, now: float) -> int:
        if key not in self._events:
            return 0
        return len(self._expire(key, now))

    def add(self, key: str, now: float) -> int:
        """Record one event; return the (saturated) count in the window."""
        if key in self._events:
            self._events.move_to_end(key)  # now the most recently seen
        elif len(self._events) >= self.max_keys:
            self.purge(now)  # expired keys sit at the front
            if len(self._events) >= self.max_keys:
                # Every tracked key is active: evict the least recently seen.
                self._events.popitem(last=False)
        q = self._expire(key, now)
        q.append(now)
        return len(q)

    def purge(self, now: float) -> int:
        """Drop expired keys from the front; return how many were removed.

        Stops at the first active key, so the cost is proportional to the
        number of keys removed, not to the size of the table.
        """
        cutoff = now - self.window
        removed = 0
        while self._events:
            first_key = next(iter(self._events))
            if not self._is_stale(self._events[first_key], cutoff):
                break
            del self._events[first_key]
            removed += 1
        return removed

    def keys_oldest_first(self) -> List[str]:
        """Tracked keys from least to most recently seen (for tests)."""
        return list(self._events)

    def stored_timestamps(self) -> int:
        return sum(len(q) for q in self._events.values())

    def __len__(self) -> int:
        return len(self._events)


@dataclass
class RateLimitDecision:
    allowed: bool
    #: Connections in the window, saturated at ``limit + 1``. 0 when disabled.
    count: int
    limit: int
    window_seconds: float
    #: True when ``count`` is a lower bound (the real number may be higher).
    saturated: bool = False


class RateLimiter:
    """Allow at most ``max_connections`` per IP per ``window_seconds``.

    Refused connections are counted too, so a client that keeps hammering
    stays blocked instead of being let in as soon as old entries expire.
    When disabled, nothing is recorded at all.
    """

    def __init__(
        self,
        max_connections: int,
        window_seconds: float,
        enabled: bool = True,
        clock: Clock = time.monotonic,
        max_tracked_ips: int = DEFAULT_MAX_TRACKED_IPS,
    ) -> None:
        self.max_connections = int(max_connections)
        self.window_seconds = float(window_seconds)
        self.enabled = enabled
        self._clock = clock
        self.per_ip_capacity = self.max_connections + 1
        self.max_tracked_ips = int(max_tracked_ips)
        self._counter = _SlidingWindowCounter(window_seconds, max_tracked_ips, self.per_ip_capacity)
        self._lock = threading.Lock()

    def check(self, ip: str) -> RateLimitDecision:
        if not self.enabled:
            return RateLimitDecision(True, 0, self.max_connections, self.window_seconds)
        with self._lock:
            count = self._counter.add(ip, self._clock())
        return RateLimitDecision(
            allowed=count <= self.max_connections,
            count=count,
            limit=self.max_connections,
            window_seconds=self.window_seconds,
            saturated=count >= self.per_ip_capacity,
        )

    def tracked_ips(self) -> int:
        with self._lock:
            return len(self._counter)

    def stored_timestamps(self) -> int:
        with self._lock:
            return self._counter.stored_timestamps()

    @property
    def max_stored_timestamps(self) -> int:
        """Hard upper bound on timestamps held (0 when disabled)."""
        return self.max_tracked_ips * self.per_ip_capacity if self.enabled else 0


@dataclass
class RepeatDecision:
    #: Connections in the window, saturated at ``threshold``.
    count: int
    threshold: int
    window_seconds: float
    #: True only when a *new* alert should be raised (respects cooldown).
    alert: bool
    #: True when ``count`` is a lower bound (the real number may be higher).
    saturated: bool = False


class RepeatedActivityDetector:
    """Flag IPs that connect ``threshold`` or more times within a window."""

    def __init__(
        self,
        threshold: int,
        window_seconds: float,
        cooldown_seconds: float = 60.0,
        clock: Clock = time.monotonic,
        max_tracked_ips: int = DEFAULT_MAX_TRACKED_IPS,
    ) -> None:
        self.threshold = int(threshold)
        self.window_seconds = float(window_seconds)
        self.cooldown_seconds = float(cooldown_seconds)
        self._clock = clock
        self.per_ip_capacity = self.threshold
        self.max_tracked_ips = int(max_tracked_ips)
        self._counter = _SlidingWindowCounter(window_seconds, max_tracked_ips, self.per_ip_capacity)
        #: IP -> time of its last alert, ordered oldest alert first.
        self._last_alert: "OrderedDict[str, float]" = OrderedDict()
        self._lock = threading.Lock()

    def record(self, ip: str) -> RepeatDecision:
        with self._lock:
            now = self._clock()
            count = self._counter.add(ip, now)
            alert = False
            if count >= self.threshold:
                last: Optional[float] = self._last_alert.get(ip)
                if last is None or now - last >= self.cooldown_seconds:
                    alert = True
                    if ip in self._last_alert:
                        self._last_alert.move_to_end(ip)
                    elif len(self._last_alert) >= self.max_tracked_ips:
                        self._prune_alerts(now)
                    self._last_alert[ip] = now
        return RepeatDecision(count, self.threshold, self.window_seconds, alert,
                              saturated=count >= self.per_ip_capacity)

    def _prune_alerts(self, now: float) -> None:
        """Keep the cooldown table bounded (called with the lock held).

        Entries are ordered by alert time, so expired cooldowns are popped
        from the front; if none expired, the oldest alert is dropped. Each
        step is amortised O(1), like the IP table above.
        """
        while self._last_alert:
            first_ip, alerted_at = next(iter(self._last_alert.items()))
            if now - alerted_at < self.cooldown_seconds:
                break
            del self._last_alert[first_ip]
        if len(self._last_alert) >= self.max_tracked_ips:
            self._last_alert.popitem(last=False)

    def current_count(self, ip: str) -> int:
        """Connections in the window for ``ip``, saturated at ``threshold``."""
        with self._lock:
            return self._counter.count(ip, self._clock())

    def tracked_ips(self) -> int:
        with self._lock:
            return len(self._counter)

    def stored_timestamps(self) -> int:
        with self._lock:
            return self._counter.stored_timestamps()

    def alert_entries(self) -> int:
        with self._lock:
            return len(self._last_alert)

    @property
    def max_stored_timestamps(self) -> int:
        """Hard upper bound on timestamps held."""
        return self.max_tracked_ips * self.per_ip_capacity

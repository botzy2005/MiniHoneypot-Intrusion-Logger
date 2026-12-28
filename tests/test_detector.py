import threading
import unittest

import helpers  # noqa: F401
from minihoneypot.detector import RateLimiter, RepeatedActivityDetector


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class RateLimiterTest(unittest.TestCase):
    def test_allows_up_to_limit_then_refuses(self):
        clock = FakeClock()
        rl = RateLimiter(3, 10, clock=clock)
        self.assertEqual([rl.check("10.0.0.1").allowed for _ in range(5)], [True, True, True, False, False])

    def test_window_slides(self):
        clock = FakeClock()
        rl = RateLimiter(2, 10, clock=clock)
        rl.check("10.0.0.1")
        rl.check("10.0.0.1")
        self.assertFalse(rl.check("10.0.0.1").allowed)
        clock.advance(10.1)
        self.assertTrue(rl.check("10.0.0.1").allowed)

    def test_refused_attempts_keep_client_blocked(self):
        clock = FakeClock()
        rl = RateLimiter(2, 10, clock=clock)
        for _ in range(2):
            rl.check("10.0.0.1")
        for _ in range(5):  # keeps hammering every 3s
            clock.advance(3)
            self.assertFalse(rl.check("10.0.0.1").allowed)

    def test_ips_are_independent(self):
        rl = RateLimiter(1, 60, clock=FakeClock())
        self.assertTrue(rl.check("10.0.0.1").allowed)
        self.assertTrue(rl.check("10.0.0.2").allowed)
        self.assertFalse(rl.check("10.0.0.1").allowed)

    def test_disabled_always_allows(self):
        rl = RateLimiter(1, 60, enabled=False, clock=FakeClock())
        self.assertTrue(all(rl.check("10.0.0.1").allowed for _ in range(10)))

    def test_memory_is_bounded(self):
        clock = FakeClock()
        rl = RateLimiter(5, 60, clock=clock, max_tracked_ips=100)
        for i in range(1000):
            rl.check(f"10.0.{i // 256}.{i % 256}")
        self.assertLessEqual(rl.tracked_ips(), 100)

    def test_thread_safety(self):
        rl = RateLimiter(1000, 60)
        allowed = []
        lock = threading.Lock()

        def worker():
            for _ in range(200):
                result = rl.check("10.0.0.9").allowed
                with lock:
                    allowed.append(result)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(sum(allowed), 1000)  # exactly the limit, no lost updates


class RepeatedActivityDetectorTest(unittest.TestCase):
    def test_alert_at_threshold_only_once_within_cooldown(self):
        clock = FakeClock()
        det = RepeatedActivityDetector(3, 60, cooldown_seconds=60, clock=clock)
        alerts = [det.record("10.0.0.1").alert for _ in range(6)]
        self.assertEqual(alerts, [False, False, True, False, False, False])

    def test_alert_again_after_cooldown(self):
        clock = FakeClock()
        det = RepeatedActivityDetector(2, 60, cooldown_seconds=30, clock=clock)
        det.record("10.0.0.1")
        self.assertTrue(det.record("10.0.0.1").alert)
        clock.advance(31)
        self.assertTrue(det.record("10.0.0.1").alert)

    def test_slow_connections_do_not_alert(self):
        clock = FakeClock()
        det = RepeatedActivityDetector(3, 10, clock=clock)
        for _ in range(10):
            self.assertFalse(det.record("10.0.0.1").alert)
            clock.advance(6)

    def test_counts_reported(self):
        det = RepeatedActivityDetector(5, 60, clock=FakeClock())
        for _ in range(4):
            det.record("10.0.0.1")
        self.assertEqual(det.current_count("10.0.0.1"), 4)
        self.assertEqual(det.current_count("10.0.0.2"), 0)


class ReferenceCounter:
    """Unbounded sliding window used as the source of truth in tests."""

    def __init__(self, window):
        self.window = window
        self.times = []

    def add(self, now):
        self.times = [t for t in self.times if t > now - self.window]
        self.times.append(now)
        return len(self.times)


EVENTS = 100_000


class BoundedMemoryTest(unittest.TestCase):
    """Review finding: per-IP storage must not grow with traffic volume."""

    def test_rate_limiter_100k_events_from_one_ip_stay_bounded(self):
        clock = FakeClock()
        rl = RateLimiter(30, 60, clock=clock)
        refused = 0
        for _ in range(EVENTS):
            clock.advance(0.0001)  # 100k events in 10 seconds: all inside the window
            if not rl.check("203.0.113.7").allowed:
                refused += 1
        self.assertEqual(refused, EVENTS - 30)  # enforcement unchanged
        self.assertEqual(rl.stored_timestamps(), 31)  # limit + 1
        self.assertLessEqual(rl.stored_timestamps(), rl.max_stored_timestamps)

    def test_detector_100k_events_from_one_ip_stay_bounded(self):
        clock = FakeClock()
        det = RepeatedActivityDetector(5, 60, cooldown_seconds=60, clock=clock)
        alerts = 0
        for _ in range(EVENTS):
            clock.advance(0.0001)
            alerts += det.record("203.0.113.7").alert
        self.assertEqual(alerts, 1)  # one alert per cooldown, as before
        self.assertEqual(det.stored_timestamps(), 5)  # threshold
        self.assertEqual(det.alert_entries(), 1)

    def test_detector_alerts_again_after_each_cooldown_under_sustained_load(self):
        clock = FakeClock()
        det = RepeatedActivityDetector(5, 60, cooldown_seconds=30, clock=clock)
        alerts = 0
        for _ in range(EVENTS):
            clock.advance(0.01)  # 100k events over 1,000 seconds
            alerts += det.record("203.0.113.7").alert
        # First alert at the 5th event, then one every 30 s of the remaining ~1,000 s.
        self.assertEqual(alerts, 34)
        self.assertEqual(det.stored_timestamps(), 5)

    def test_disabled_rate_limiter_stores_nothing(self):
        rl = RateLimiter(30, 60, enabled=False, clock=FakeClock())
        for _ in range(EVENTS):
            self.assertTrue(rl.check("203.0.113.7").allowed)
        self.assertEqual(rl.stored_timestamps(), 0)
        self.assertEqual(rl.tracked_ips(), 0)
        self.assertEqual(rl.max_stored_timestamps, 0)
        self.assertEqual(rl.check("203.0.113.7").count, 0)

    def test_many_ips_and_events_respect_global_bound(self):
        clock = FakeClock()
        rl = RateLimiter(10, 60, clock=clock, max_tracked_ips=500)
        det = RepeatedActivityDetector(5, 60, clock=clock, max_tracked_ips=500)
        for i in range(EVENTS):
            clock.advance(0.0001)
            n = i % 2000  # exactly 2,000 IPs, 50 events each
            ip = f"10.{n // 256}.{n % 256}.1"
            rl.check(ip)
            det.record(ip)
        self.assertLessEqual(rl.tracked_ips(), 500)
        self.assertLessEqual(rl.stored_timestamps(), 500 * 11)
        self.assertLessEqual(det.tracked_ips(), 500)
        self.assertLessEqual(det.stored_timestamps(), 500 * 5)
        self.assertLessEqual(det.alert_entries(), 500)

    def test_old_timestamps_expire_with_bounded_storage(self):
        clock = FakeClock()
        rl = RateLimiter(3, 10, clock=clock)
        det = RepeatedActivityDetector(3, 10, clock=clock)
        for _ in range(1000):
            rl.check("10.0.0.1")
            det.record("10.0.0.1")
        clock.advance(10.001)  # whole window passes
        self.assertEqual(det.current_count("10.0.0.1"), 0)
        decision = rl.check("10.0.0.1")
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.count, 1)
        self.assertFalse(decision.saturated)

    def test_bounded_decisions_match_unbounded_reference(self):
        """Random traffic: capped storage must make identical decisions."""
        import random

        rng = random.Random(1234)
        clock = FakeClock()
        limit, threshold, window = 7, 4, 5.0
        rl = RateLimiter(limit, window, clock=clock)
        det = RepeatedActivityDetector(threshold, window, cooldown_seconds=0, clock=clock)
        ref = ReferenceCounter(window)
        for _ in range(20_000):
            clock.advance(rng.choice([0.01, 0.1, 0.5, 1.0, 3.0, 7.0]))
            true_count = ref.add(clock.now)
            decision = rl.check("10.0.0.1")
            self.assertEqual(decision.allowed, true_count <= limit)
            self.assertEqual(decision.count, min(true_count, limit + 1))
            repeat = det.record("10.0.0.1")
            self.assertEqual(repeat.alert, true_count >= threshold)  # cooldown 0
            self.assertEqual(repeat.count, min(true_count, threshold))

    def test_saturated_flag(self):
        clock = FakeClock()
        rl = RateLimiter(2, 60, clock=clock)
        self.assertEqual([rl.check("ip").saturated for _ in range(4)], [False, False, True, True])
        det = RepeatedActivityDetector(3, 60, clock=clock)
        self.assertEqual([det.record("ip").saturated for _ in range(4)], [False, False, True, True])


class PreviousAlgorithmReference:
    """The pre-LRU eviction algorithm, kept here as a test oracle.

    Unbounded per-IP timestamps, a plain dict of IPs, and on a new IP when
    full: remove *every* expired IP (full scan), then if still full remove
    the IP with the smallest last-seen time (second full scan). Alert
    cooldowns use the same scan-based pruning.
    """

    def __init__(self, limit, threshold, window, cooldown, max_keys):
        self.limit, self.threshold, self.window = limit, threshold, window
        self.cooldown, self.max_keys = cooldown, max_keys
        self.rl_times, self.det_times, self.last_alert = {}, {}, {}

    def _add(self, table, ip, now):
        cutoff = now - self.window
        if ip not in table and len(table) >= self.max_keys:
            for k in [k for k, t in table.items() if not t or t[-1] <= cutoff]:
                del table[k]
            if len(table) >= self.max_keys:
                del table[min(table, key=lambda k: table[k][-1] if table[k] else 0.0)]
        times = [t for t in table.get(ip, []) if t > cutoff]
        times.append(now)
        table[ip] = times
        return len(times)

    def check(self, ip, now):
        count = self._add(self.rl_times, ip, now)
        return count <= self.limit, min(count, self.limit + 1)

    def record(self, ip, now):
        count = self._add(self.det_times, ip, now)
        alert = False
        if count >= self.threshold:
            last = self.last_alert.get(ip)
            if last is None or now - last >= self.cooldown:
                alert = True
                if ip not in self.last_alert and len(self.last_alert) >= self.max_keys:
                    for k in [k for k, t in self.last_alert.items() if now - t >= self.cooldown]:
                        del self.last_alert[k]
                    if len(self.last_alert) >= self.max_keys:
                        del self.last_alert[min(self.last_alert, key=self.last_alert.__getitem__)]
                self.last_alert[ip] = now
        return alert, min(count, self.threshold)


class LruEvictionTest(unittest.TestCase):
    """O(1) least-recently-seen eviction of tracked IPs."""

    def _counter(self, rl):
        return rl._counter  # internal, inspected only by tests

    def test_least_recently_used_ip_is_evicted(self):
        clock = FakeClock()
        rl = RateLimiter(100, 60, clock=clock, max_tracked_ips=3)
        for ip in ("a", "b", "c"):
            clock.advance(1)
            rl.check(ip)
        clock.advance(1)
        rl.check("a")  # "a" becomes the most recently seen; "b" is now the oldest
        clock.advance(1)
        rl.check("d")  # table full of active IPs -> evict "b"
        self.assertEqual(self._counter(rl).keys_oldest_first(), ["c", "a", "d"])
        self.assertEqual(rl.check("a").count, 3)  # survivors keep their history

    def test_expired_ips_are_cleaned_up_before_any_active_ip(self):
        clock = FakeClock()
        rl = RateLimiter(100, 10, clock=clock, max_tracked_ips=3)
        rl.check("old-1")
        rl.check("old-2")
        clock.advance(8)
        rl.check("active")
        clock.advance(3)  # old-1/old-2 last seen 11s ago (expired); "active" 3s ago
        rl.check("new")
        self.assertEqual(self._counter(rl).keys_oldest_first(), ["active", "new"])
        self.assertEqual(rl.check("active").count, 2)

    def test_purge_removes_only_expired_ips(self):
        clock = FakeClock()
        rl = RateLimiter(100, 10, clock=clock)
        for ip in ("x1", "x2", "x3"):
            rl.check(ip)
        clock.advance(5)
        rl.check("y1")
        clock.advance(6)  # x* expired, y1 still active
        removed = self._counter(rl).purge(clock.now)
        self.assertEqual(removed, 3)
        self.assertEqual(self._counter(rl).keys_oldest_first(), ["y1"])

    def test_active_ip_eviction_resets_that_ips_history(self):
        clock = FakeClock()
        rl = RateLimiter(2, 60, clock=clock, max_tracked_ips=2)
        for _ in range(3):
            rl.check("busy")
        self.assertFalse(rl.check("busy").allowed)
        clock.advance(1)
        rl.check("other-1")
        clock.advance(1)
        rl.check("other-2")  # both slots active; "busy" is least recently seen -> evicted
        self.assertEqual(self._counter(rl).keys_oldest_first(), ["other-1", "other-2"])
        self.assertTrue(rl.check("busy").allowed)  # documented trade-off of a bounded table
        det = RepeatedActivityDetector(3, 60, clock=clock, max_tracked_ips=2)
        for ip in ("p", "q", "r"):
            det.record(ip)
        self.assertEqual(det._counter.keys_oldest_first(), ["q", "r"])

    def test_repeated_events_from_one_ip_do_not_evict_others(self):
        clock = FakeClock()
        rl = RateLimiter(5, 60, clock=clock, max_tracked_ips=3)
        det = RepeatedActivityDetector(5, 60, clock=clock, max_tracked_ips=3)
        for ip in ("a", "b", "c"):
            rl.check(ip)
            det.record(ip)
        for _ in range(EVENTS):
            clock.advance(0.0001)
            rl.check("c")
            det.record("c")
        self.assertEqual(self._counter(rl).keys_oldest_first(), ["a", "b", "c"])
        self.assertEqual(rl.stored_timestamps(), 1 + 1 + 6)
        self.assertEqual(det.stored_timestamps(), 1 + 1 + 5)

    def test_100k_events_across_2000_ips_without_eviction(self):
        clock = FakeClock()
        rl = RateLimiter(30, 60, clock=clock)  # default 10,000-IP table: no eviction needed
        det = RepeatedActivityDetector(5, 60, cooldown_seconds=60, clock=clock)
        refused = alerts = 0
        for i in range(EVENTS):
            clock.advance(0.0001)  # 10 s in total, everything stays in the window
            n = i % 2000
            ip = f"198.51.{n // 256}.{n % 256}"
            refused += not rl.check(ip).allowed
            alerts += det.record(ip).alert
        # Each IP: 50 events -> 30 allowed + 20 refused, exactly one alert.
        self.assertEqual(refused, 2000 * 20)
        self.assertEqual(alerts, 2000)
        self.assertEqual(rl.tracked_ips(), 2000)
        self.assertEqual(rl.stored_timestamps(), 2000 * 31)
        self.assertEqual(det.stored_timestamps(), 2000 * 5)
        self.assertEqual(det.alert_entries(), 2000)

    def test_100k_events_across_2000_ips_with_constant_eviction(self):
        clock = FakeClock()
        rl = RateLimiter(30, 60, clock=clock, max_tracked_ips=500)
        det = RepeatedActivityDetector(5, 60, clock=clock, max_tracked_ips=500)
        allowed = alerts = 0
        for i in range(EVENTS):
            clock.advance(0.0001)
            n = i % 2000  # round-robin over exactly 2,000 IPs
            ip = f"198.51.{n // 256}.{n % 256}"
            decision = rl.check(ip)
            allowed += decision.allowed
            self.assertEqual(decision.count, 1)  # LRU evicted it 1,500 events ago
            alerts += det.record(ip).alert
        self.assertEqual(allowed, EVENTS)
        self.assertEqual(alerts, 0)
        self.assertEqual(rl.tracked_ips(), 500)
        self.assertEqual(det.tracked_ips(), 500)
        self.assertEqual(rl.stored_timestamps(), 500)

    def test_decisions_identical_to_unbounded_reference_many_ips(self):
        import random

        rng = random.Random(99)
        clock = FakeClock()
        limit, threshold, window = 6, 4, 5.0
        rl = RateLimiter(limit, window, clock=clock)  # table larger than IP count
        det = RepeatedActivityDetector(threshold, window, cooldown_seconds=0, clock=clock)
        refs = {}
        for _ in range(30_000):
            clock.advance(rng.choice([0.001, 0.05, 0.2, 1.0, 4.0]))
            ip = f"10.0.0.{rng.randrange(40)}"
            true_count = refs.setdefault(ip, ReferenceCounter(window)).add(clock.now)
            decision = rl.check(ip)
            self.assertEqual(decision.allowed, true_count <= limit)
            self.assertEqual(decision.count, min(true_count, limit + 1))
            repeat = det.record(ip)
            self.assertEqual(repeat.alert, true_count >= threshold)
            self.assertEqual(repeat.count, min(true_count, threshold))

    def test_decisions_identical_to_previous_algorithm_under_eviction(self):
        """Small tables force constant expiry cleanup and active eviction."""
        import random

        # threshold 1 alerts on every event outside the cooldown, which keeps
        # the alert-cooldown table full and exercises its pruning heavily.
        cases = ((1, 8, 0.0, 3), (2, 15, 2.0, 3), (3, 25, 7.5, 3), (4, 10, 3.0, 1), (5, 20, 9.0, 1))
        for seed, max_keys, cooldown, threshold in cases:
            with self.subTest(seed=seed, max_keys=max_keys, threshold=threshold):
                rng = random.Random(seed)
                clock = FakeClock()
                limit, window = 5, 4.0
                rl = RateLimiter(limit, window, clock=clock, max_tracked_ips=max_keys)
                det = RepeatedActivityDetector(threshold, window, cooldown_seconds=cooldown, clock=clock,
                                               max_tracked_ips=max_keys)
                ref = PreviousAlgorithmReference(limit, threshold, window, cooldown, max_keys)
                for step in range(20_000):
                    clock.advance(rng.choice([0.001, 0.02, 0.1, 0.5, 2.0, 5.0]))
                    ip = f"172.16.0.{rng.randrange(60)}"
                    expected_allowed, expected_count = ref.check(ip, clock.now)
                    decision = rl.check(ip)
                    self.assertEqual((decision.allowed, decision.count), (expected_allowed, expected_count), step)
                    expected_alert, expected_repeat = ref.record(ip, clock.now)
                    repeat = det.record(ip)
                    self.assertEqual((repeat.alert, repeat.count), (expected_alert, expected_repeat), step)
                self.assertEqual(sorted(rl._counter.keys_oldest_first()), sorted(ref.rl_times))
                self.assertEqual(sorted(det._counter.keys_oldest_first()), sorted(ref.det_times))
                self.assertEqual(sorted(det._last_alert), sorted(ref.last_alert))

    def test_alert_cooldown_table_prunes_oldest_alert_not_reused_entry(self):
        clock = FakeClock()
        det = RepeatedActivityDetector(1, 60, cooldown_seconds=10, clock=clock, max_tracked_ips=2)
        ref = PreviousAlgorithmReference(100, 1, 60, 10, 2)
        # t=11: A alerts again, so it becomes the newest entry.
        # t=12: C arrives with the table full -> the expired entry B is pruned, A is kept.
        # t=13: A is still inside its cooldown -> no duplicate alert.
        # t=14: B arrives, nothing has expired -> the oldest alert (A at 11) is dropped.
        timeline = [(0, "A", True), (1, "B", True), (11, "A", True), (12, "C", True), (13, "A", False),
                    (14, "B", True)]
        start = clock.now
        for offset, ip, expected in timeline:
            clock.now = start + offset
            self.assertEqual(ref.record(ip, clock.now)[0], expected, ("reference", offset, ip))
            self.assertEqual(det.record(ip).alert, expected, (offset, ip))
        self.assertEqual(list(det._last_alert), ["C", "B"])
        self.assertEqual(sorted(det._last_alert), sorted(ref.last_alert))

    def test_concurrent_use_with_eviction(self):
        rl = RateLimiter(1000, 60, max_tracked_ips=50)
        errors = []

        def worker(n):
            try:
                for i in range(2000):
                    rl.check(f"10.{n}.{i % 100}.1")
            except Exception as exc:  # pragma: no cover - would be a bug
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])
        self.assertLessEqual(rl.tracked_ips(), 50)
        counter = rl._counter
        self.assertEqual(len(counter.keys_oldest_first()), len(counter))


if __name__ == "__main__":
    unittest.main()

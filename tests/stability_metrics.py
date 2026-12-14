"""Offline boundary checks for the soak evaluator. Not a stability run."""
import contextlib
import io
import json
import unittest
from unittest.mock import patch

from stability import measure_idle, verify_observation
from monitor_reference import compare_link


class MeasurementTest(unittest.TestCase):
    def sample(self, duration=86400.0, **changes):
        start = dict(threads=4, fds=12, rss_kib=10000)
        verify_observation({"duration_seconds": duration, "baseline": start,
                            "end": dict(start, **changes)}, 86400)

    def test_exact_duration(self):
        self.sample(rss_kib=10499)
        self.sample(86400.1, rss_kib=9400)
        with self.assertRaises(AssertionError):
            self.sample(86399.999)

    def test_strict_rss(self):
        for bad in [0, 10500, 10501]:
            with self.subTest(rss=bad), self.assertRaises(AssertionError):
                self.sample(rss_kib=bad)

    def test_idle_window_is_not_shortened_by_heartbeat_jitter(self):
        ticks = [0]

        def heartbeat(*args):
            ticks[0] += 20_000_000

        def sleep(seconds):
            ticks[0] += round(seconds * 1_000_000_000)

        with patch("stability.time.monotonic_ns", side_effect=lambda: ticks[0]), \
                patch("stability.time.sleep", side_effect=sleep), \
                patch("stability.cpu_seconds", return_value=0), \
                patch("stability.resources", return_value={"threads": 4, "rss_kib": 29000}), \
                patch("stability.ping", side_effect=heartbeat), \
                contextlib.redirect_stdout(io.StringIO()) as log:
            measure_idle(None, None, None, None, None, None, 300)
        sample = json.loads(log.getvalue())
        self.assertGreaterEqual(sample["idle_seconds"], 300)
        self.assertGreaterEqual(sample["cpu_window_seconds"], 60)

    def test_reference_link_uses_exact_id_and_raw_counters(self):
        def answer(*args):
            self.assertEqual(args, ("ip", "-j", "-s", "link", "show", "dev", "test.1"))
            return json.dumps([{"ifname": "test.1", "stats64": {
                "rx": {"bytes": 8}, "tx": {"bytes": 20}}}])

        seen = []
        rows = [{"name": "lo", "rx_bytes": 10, "tx_bytes": 50},
                {"name": "test.1", "rx_bytes": 2**32 + 8, "rx_bytes_raw": 8, "tx_bytes": 20}]
        compare_link(rows, "test.1", answer, lambda *args: seen.append(args))
        self.assertEqual(seen, [("test.1:rx_bytes", 8, 8), ("test.1:tx_bytes", 20, 20)])
        with self.assertRaises(AssertionError):
            compare_link(rows, "missing", answer, None)
        with self.assertRaises(ValueError):
            compare_link(rows, "-not-a-name", answer, None)

    def test_resource_counts(self):
        for changed in [{"fds": 13}, {"threads": 5}]:
            with self.subTest(change=changed), self.assertRaises(AssertionError):
                self.sample(**changed)


if __name__ == "__main__":
    unittest.main()

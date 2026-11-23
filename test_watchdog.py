import json
import tempfile
import unittest

from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest import mock

import watchdog


class WatchdogTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime.now(timezone.utc)
        self.detector = {
            "engine": "detect_service",
            "checked_at": self.now.isoformat(),
            "observe_error": False,
        }

    def test_fresh_healthy_service_is_healthy(self):
        self.assertEqual(
            watchdog.evaluate({"healthy": True}, self.detector, self.now),
            "HEALTHY",
        )

    def test_fresh_failed_service_is_unhealthy(self):
        self.assertEqual(
            watchdog.evaluate({"healthy": False}, self.detector, self.now),
            "UNHEALTHY",
        )

    def test_missing_detector_is_unknown(self):
        self.assertEqual(watchdog.evaluate({"healthy": True}, None), "UNKNOWN")

    def test_stale_detector_is_unknown(self):
        self.detector["checked_at"] = (self.now - timedelta(seconds=30)).isoformat()
        self.assertEqual(
            watchdog.evaluate({"healthy": True}, self.detector, self.now),
            "UNKNOWN",
        )

    def test_future_detector_timestamp_is_unknown(self):
        self.detector["checked_at"] = (self.now + timedelta(seconds=5)).isoformat()
        self.assertEqual(
            watchdog.evaluate({"healthy": True}, self.detector, self.now),
            "UNKNOWN",
        )

    def test_observation_error_is_unknown(self):
        self.detector["observe_error"] = True
        self.assertEqual(
            watchdog.evaluate({"healthy": True}, self.detector, self.now),
            "UNKNOWN",
        )

    def test_wrong_detector_engine_is_unknown(self):
        self.detector["engine"] = "other"
        self.assertEqual(
            watchdog.evaluate({"healthy": True}, self.detector, self.now),
            "UNKNOWN",
        )

    def test_only_state_transitions_are_logged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            detector_file = root / "detector.json"
            state_file = root / "state.json"
            event_file = root / "events.jsonl"
            detector_file.write_text(json.dumps(self.detector))

            probe = mock.Mock(return_value={"healthy": True, "http_status": 200})
            watchdog.observe_once(probe, detector_file, state_file, event_file)
            watchdog.observe_once(probe, detector_file, state_file, event_file)

            events = event_file.read_text().splitlines()
            self.assertEqual(len(events), 1)
            self.assertEqual(json.loads(events[0])["to"], "HEALTHY")

            probe.return_value = {"healthy": False, "http_status": 503}
            watchdog.observe_once(probe, detector_file, state_file, event_file)

            events = [json.loads(line) for line in event_file.read_text().splitlines()]
            self.assertEqual(len(events), 2)
            self.assertEqual(events[-1]["from"], "HEALTHY")
            self.assertEqual(events[-1]["to"], "UNHEALTHY")
            self.assertFalse(events[-1]["recovery_triggered"])

    def test_observation_never_requests_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            detector_file = root / "detector.json"
            detector_file.write_text(json.dumps(self.detector))
            result = watchdog.observe_once(
                lambda: {"healthy": True},
                detector_file,
                root / "state.json",
                root / "events.jsonl",
            )
            self.assertEqual(result["mode"], "DETECTOR_SUPERVISED")
            self.assertFalse(result["recovery_triggered"])


    def test_watchdog_reports_detector_owned_service_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            detector_file = root / "detector.json"
            recovery_file = root / "recovery.json"
            detector_file.write_text(json.dumps(self.detector))
            recovery_file.write_text(json.dumps({"active_attempts": [{
                "classification": "service_stopped",
                "incident_id": "a" * 32,
                "recovery_status": "RECOVERED",
                "recovery_action": "restart_service",
                "verified": True,
            }]}))
            result = watchdog.observe_once(
                lambda: {"healthy": True, "http_status": 200},
                detector_file, root / "state.json", root / "events.jsonl",
                recovery_file,
            )
            self.assertEqual(result["recovery"]["owner"], "detect_service")
            self.assertEqual(result["recovery"]["state"], "RECOVERED")
            self.assertTrue(result["recovery"]["verified"])
            self.assertTrue(result["recovery_triggered"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

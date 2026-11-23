import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import dashboard


class DashboardWatchdogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.state_file = Path(self.temp.name) / "watchdog_state.json"
        self.patch = patch.object(dashboard, "WATCHDOG_STATE_FILE", self.state_file)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.temp.cleanup()

    def write_state(self, **overrides):
        data = {
            "state": "HEALTHY",
            "mode": "OBSERVE_ONLY",
            "observed_at": datetime.now(timezone.utc).isoformat(),
            "detector_fresh": True,
            "recovery_triggered": False
        }
        data.update(overrides)
        self.state_file.write_text(json.dumps(data))

    def test_fresh_healthy_state(self):
        self.write_state()
        self.assertEqual(dashboard.read_watchdog_status()["state"], "HEALTHY")

    def test_missing_file_is_unknown(self):
        self.assertEqual(dashboard.read_watchdog_status()["state"], "UNKNOWN")

    def test_stale_state_is_unknown(self):
        old = (datetime.now(timezone.utc) - timedelta(seconds=60)).isoformat()
        self.write_state(observed_at=old)
        self.assertEqual(dashboard.read_watchdog_status()["state"], "UNKNOWN")

    def test_detector_not_fresh_is_unknown(self):
        self.write_state(detector_fresh=False)
        self.assertEqual(dashboard.read_watchdog_status()["state"], "UNKNOWN")

    def test_recovery_is_never_triggered(self):
        self.write_state()
        self.assertFalse(dashboard.read_watchdog_status()["recovery_triggered"])


if __name__ == "__main__":
    unittest.main()

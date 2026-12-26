import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from detect_ssh_failures import detect


class DetectSSHFailuresTests(unittest.TestCase):
    def test_threshold_alerts_only_repeated_sources(self):
        lines = [
            "Failed password for root from 192.0.2.1 port 1 ssh2",
            "Failed password for guest from 192.0.2.1 port 2 ssh2",
            "Failed password for demo from 198.51.100.3 port 3 ssh2",
        ]
        counts, alerts = detect(lines, 2)
        self.assertEqual(counts["192.0.2.1"], 2)
        self.assertEqual(alerts, {"192.0.2.1": 2})

    def test_no_alert_when_input_is_empty(self):
        self.assertEqual(detect([], 1), ({}, {}))


if __name__ == "__main__":
    unittest.main()

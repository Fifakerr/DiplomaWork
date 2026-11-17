import json
import unittest
from pathlib import Path

from ssh_rule import FAILURE_THRESHOLD, WINDOW, RULE_ID, detect_ssh_bursts


FIXTURES = json.loads(
    (Path(__file__).parent / "fixtures" / "ssh_events.json").read_text(encoding="utf-8")
)


class SshRuleTests(unittest.TestCase):
    def test_single_failure_then_success_does_not_alert(self):
        findings = detect_ssh_bursts(FIXTURES["single_failure_then_success"])

        self.assertEqual([], findings)

    def test_three_failures_then_success_alerts_with_source_event_ids(self):
        events = FIXTURES["burst_then_success"]
        findings = detect_ssh_bursts(events)

        self.assertEqual(3, FAILURE_THRESHOLD)
        self.assertEqual(300, WINDOW.total_seconds())
        self.assertEqual(1, len(findings))
        self.assertEqual(
            {
                "rule_id": RULE_ID,
                "user": "alice",
                "host": "linux-01",
                "success_event_id": "burst-success-1",
                "evidence_event_ids": [
                    "burst-failure-1",
                    "burst-failure-2",
                    "burst-failure-3",
                    "burst-success-1",
                ],
            },
            findings[0],
        )
        event_ids = {event["event_id"] for event in events}
        self.assertTrue(set(findings[0]["evidence_event_ids"]) <= event_ids)


if __name__ == "__main__":
    unittest.main()

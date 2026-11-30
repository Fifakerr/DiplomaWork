"""Synthetic checks for the post-test, source-ordered SSH candidate."""

import tempfile
import unittest
from pathlib import Path

from ssh_auth_features_ordered import load_episode_observation
from ssh_ordered import detect_ssh_bursts, preceding_failures


class OrderedSshTests(unittest.TestCase):
    @staticmethod
    def event(line, kind, *, source="fixture.log", second="10:00:02"):
        return {
            "event_id": f"{source}#L{line}", "raw_ref": f"{source}#L{line}",
            "event_time": f"2026-11-30T{second}Z", "host": "host",
            "user": "alice", "event_type": kind,
        }

    def test_same_second_uses_only_proven_source_line_order(self):
        success = self.event(10, "login_success")
        earlier = self.event(9, "password_failure")
        later = self.event(11, "password_failure")
        other = self.event(8, "password_failure", source="other.log")
        unknown = dict(self.event(7, "password_failure"), raw_ref=None)
        before = self.event(1, "password_failure", second="10:00:00")
        events = [success, later, other, unknown, earlier, before]
        self.assertEqual(
            [before["event_id"], earlier["event_id"]],
            [event["event_id"] for event in preceding_failures(events, success)],
        )
        self.assertEqual([], detect_ssh_bursts(events))
        third = self.event(2, "password_failure", second="10:00:01")
        finding = detect_ssh_bursts([success, *events[1:], third])
        self.assertEqual(1, len(finding))
        self.assertEqual(
            [before["event_id"], third["event_id"], earlier["event_id"], success["event_id"]],
            finding[0]["evidence_event_ids"],
        )

    def test_features_and_rule_count_same_second_source_predecessor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = "tests/fixtures/tie.log"
            path = root / source
            path.parent.mkdir(parents=True)
            path.write_text("\n".join((
                "Nov 30 10:00:00 host sshd[1]: Failed password for alice from 127.0.0.1 port 10001 ssh2",
                "Nov 30 10:00:01 host sshd[2]: Failed password for alice from 127.0.0.1 port 10002 ssh2",
                "Nov 30 10:00:02 host sshd[3]: Failed password for alice from 127.0.0.1 port 10003 ssh2",
                "Nov 30 10:00:02 host sshd[4]: Accepted password for alice from 127.0.0.1 port 10004 ssh2",
            )) + "\n", encoding="utf-8")
            episode = {
                "episode_id": "synthetic_tie", "source": source,
                "year": 2026, "utc_offset": "+00:00",
                "start_utc": "2026-11-30T10:00:00Z",
                "end_utc": "2026-11-30T10:00:02Z",
            }
            observation = load_episode_observation(episode, root=root)
            self.assertEqual(3, observation["feature_values"]["failure_count_5m"])
            self.assertEqual(4, observation["feature_values"]["distinct_connection_count_5m"])
            self.assertEqual(0.0, observation["feature_values"]["last_failure_gap_seconds"])
            finding = detect_ssh_bursts(observation["events"])
            self.assertEqual(1, len(finding))
            self.assertEqual([f"{source}#L{n}" for n in (1, 2, 3, 4)],
                             finding[0]["evidence_event_ids"])


if __name__ == "__main__":
    unittest.main()

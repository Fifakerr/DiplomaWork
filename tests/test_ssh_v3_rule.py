"""Prospective v3 SSH behavior controls, independent of construction intent."""

import unittest

from ssh_v3_rule import detect_ssh_bursts


def event(line, time, kind, *, user="alice", host="lab"):
    ref = f"SRC#L{line}"
    return {"event_id": ref, "raw_ref": ref, "event_time": time,
            "event_type": kind, "user": user, "host": host}


class V3SshRuleTests(unittest.TestCase):
    def test_one_error_then_success_has_no_match(self):
        events = [event(1, "2026-12-03T13:00:00Z", "password_failure"),
                  event(2, "2026-12-03T13:00:01Z", "login_success")]
        self.assertEqual([], detect_ssh_bursts(events))

    def test_two_errors_then_success_links_original_lines(self):
        events = [event(2, "2026-12-03T13:00:00Z", "password_failure"),
                  event(4, "2026-12-03T13:00:02Z", "password_failure"),
                  event(6, "2026-12-03T13:00:03Z", "login_success")]
        self.assertEqual(["SRC#L2", "SRC#L4", "SRC#L6"],
                         detect_ssh_bursts(events)[0]["evidence_event_ids"])

    def test_same_second_requires_proven_source_order(self):
        events = [event(2, "2026-12-03T13:00:00Z", "password_failure"),
                  event(4, "2026-12-03T13:00:00Z", "password_failure"),
                  event(5, "2026-12-03T13:00:00Z", "login_success")]
        self.assertEqual(1, len(detect_ssh_bursts(events)))
        reversed_order = [events[0], event(8, "2026-12-03T13:00:00Z", "password_failure"), events[2]]
        self.assertEqual([], detect_ssh_bursts(reversed_order))

    def test_user_host_and_window_are_separate(self):
        success = event(10, "2026-12-03T13:10:00Z", "login_success")
        events = [event(1, "2026-12-03T13:04:59Z", "password_failure"),
                  event(2, "2026-12-03T13:09:00Z", "password_failure", user="bob"),
                  event(3, "2026-12-03T13:09:30Z", "password_failure", host="other"),
                  event(4, "2026-12-03T13:09:59Z", "password_failure"), success]
        self.assertEqual([], detect_ssh_bursts(events))
        events.append(event(5, "2026-12-03T13:05:00Z", "password_failure"))
        self.assertEqual(["SRC#L5", "SRC#L4", "SRC#L10"],
                         detect_ssh_bursts(events)[0]["evidence_event_ids"])


if __name__ == "__main__":
    unittest.main()

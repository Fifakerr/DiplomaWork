"""Synthetic, source-linked checks for the standalone SSH context candidate."""

import copy
import unittest

from ssh_context_policy import apply_ssh_context, validate_record
from ssh_hybrid import fuse_ssh_results
from ssh_parser import parse_sshd_lines


class SshContextPolicyTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.lines = {}
        for number in range(1, 5):
            action = "Failed" if number < 4 else "Accepted"
            event_type = "password_failure" if number < 4 else "login_success"
            ref = f"source#L{number}"
            self.events.append({
                "event_id": ref, "raw_ref": ref,
                "event_time": f"2026-12-02T10:00:0{number}Z",
                "host": "lab-host", "user": "alice", "event_type": event_type,
            })
            self.lines[ref] = (
                f"Dec 02 10:00:0{number} lab-host sshd[100]: {action} "
                f"password for alice from 127.0.0.1 port {41000 + number} ssh2"
            )
        ids = [event["event_id"] for event in self.events]
        common = {
            "observation_id": "OBS", "case_type": "authentication",
            "window_start_utc": "2026-12-02T09:55:04Z",
            "window_end_utc": "2026-12-02T10:00:04Z",
        }
        self.rule = {
            **common, "result_id": "OBS:rule", "detector_id": "test-rule",
            "detector_version": "rule-v1", "status": "matched",
            "score_type": "boolean", "score": 1, "evidence_event_ids": ids,
        }
        self.ml = {
            **common, "result_id": "OBS:ml", "detector_id": "test-ml",
            "detector_version": "model-v1", "status": "no_match",
            "score_type": "candidate_score", "score": 0.2,
            "evidence_event_ids": ids,
        }
        self.hybrid = fuse_ssh_results("OBS", self.rule, self.ml, event_ids=ids)
        self.record = {
            "schema_version": 1, "context_id": "LAB-SSH-01",
            "source_ref": "lab-schedule:LAB-SSH-01",
            "approved_by": "lab-operator",
            "recorded_at_utc": "2026-12-02T09:50:00Z",
            "valid_from_utc": "2026-12-02T09:59:00Z",
            "valid_until_utc": "2026-12-02T10:05:00Z",
            "activity_scope": "controlled_password_retry_exercise",
            "host": "lab-host", "user": "alice", "origin_ip": "127.0.0.1",
            "max_password_failures": 3,
        }

    def apply(self, records=None, *, events=None, lines=None, rule=None,
              ml=None, hybrid=None):
        return apply_ssh_context(
            "OBS", events if events is not None else self.events,
            lines if lines is not None else self.lines,
            rule if rule is not None else self.rule,
            ml if ml is not None else self.ml,
            hybrid if hybrid is not None else self.hybrid,
            records if records is not None else (),
        )

    def test_exact_prior_record_adds_context_but_keeps_underlying_finding(self):
        original = copy.deepcopy((self.rule, self.ml, self.hybrid))
        result = self.apply([self.record])
        self.assertEqual("approved_matching", result["context_status"])
        self.assertEqual("expected_authorized_activity", result["status"])
        self.assertEqual("lab-schedule:LAB-SSH-01", result["context_ref"])
        self.assertEqual("finding", result["underlying_finding_status"])
        self.assertEqual("medium", result["underlying_priority"])
        self.assertEqual(self.hybrid["evidence_event_ids"], result["evidence_event_ids"])
        self.assertEqual(original, (self.rule, self.ml, self.hybrid))

    def test_existing_ssh_parser_events_work_with_verified_lines(self):
        lines = [self.lines[f"source#L{number}"] for number in range(1, 5)]
        parsed, skipped = parse_sshd_lines(
            lines, source="source", year=2026, utc_offset="+00:00"
        )
        self.assertEqual([], skipped)
        self.assertEqual(self.events, parsed)
        self.assertEqual("approved_matching",
                         self.apply([self.record], events=parsed)["context_status"])

    def test_absent_partial_and_ambiguous_context_remain_in_review(self):
        missing = self.apply()
        self.assertEqual("context_unavailable", missing["context_status"])
        self.assertEqual("needs_review", missing["status"])
        self.assertEqual("medium", missing["priority"])
        changes = (
            {"host": "another-host"}, {"user": "bob"},
            {"origin_ip": "127.0.0.2"},
            {"max_password_failures": 2},
            {"valid_until_utc": "2026-12-02T10:00:04Z"},
            {"valid_from_utc": "2026-12-02T10:00:02Z"},
        )
        for changed in changes:
            with self.subTest(changed=changed):
                candidate = {**self.record, **changed}
                result = self.apply([candidate])
                self.assertEqual("context_mismatch", result["context_status"])
                self.assertEqual("needs_review", result["status"])
                self.assertIsNone(result["context_ref"])
        ambiguous = self.apply([self.record, {**self.record,
                                              "context_id": "LAB-SSH-02",
                                              "source_ref": "lab-schedule:LAB-SSH-02"}])
        self.assertEqual("context_ambiguous", ambiguous["context_status"])
        self.assertEqual("needs_review", ambiguous["status"])

    def test_source_origin_and_event_identity_must_be_verified(self):
        wrong_origin = dict(self.lines)
        wrong_origin["source#L2"] = wrong_origin["source#L2"].replace(
            "127.0.0.1", "127.0.0.2"
        )
        self.assertEqual("context_mismatch",
                         self.apply([self.record], lines=wrong_origin)["context_status"])
        missing = dict(self.lines)
        del missing["source#L2"]
        with self.assertRaisesRegex(ValueError, "cannot be verified"):
            self.apply([self.record], lines=missing)
        changed = dict(self.lines)
        changed["source#L2"] = changed["source#L2"].replace("alice", "bob")
        with self.assertRaisesRegex(ValueError, "differs from source"):
            self.apply([self.record], lines=changed)
        invalid_user = dict(self.lines)
        invalid_user["source#L2"] = invalid_user["source#L2"].replace(
            "for alice", "for invalid user alice"
        )
        self.assertEqual("context_mismatch",
                         self.apply([self.record], lines=invalid_user)["context_status"])

    def test_equal_second_needs_source_line_precedence(self):
        same_second = copy.deepcopy(self.events)
        same_second[2]["event_time"] = "2026-12-02T10:00:04Z"
        aligned_lines = dict(self.lines)
        aligned_lines["source#L3"] = aligned_lines["source#L3"].replace(
            "10:00:03", "10:00:04"
        )
        self.assertEqual("approved_matching",
                         self.apply([self.record], events=same_second,
                                    lines=aligned_lines)["context_status"])
        reversed_events = copy.deepcopy(same_second)
        reversed_events[2]["event_id"] = reversed_events[2]["raw_ref"] = "source#L4"
        reversed_events[3]["event_id"] = reversed_events[3]["raw_ref"] = "source#L3"
        reversed_lines = dict(aligned_lines)
        reversed_lines["source#L3"] = self.lines["source#L4"]
        reversed_lines["source#L4"] = aligned_lines["source#L3"]
        self.assertEqual("context_mismatch",
                         self.apply([self.record], events=reversed_events,
                                    lines=reversed_lines)["context_status"])

    def test_broad_retrospective_and_label_bearing_records_fail_closed(self):
        for changed in (
            {"activity_scope": "generic-account-access"},
            {"recorded_at_utc": "2026-12-02T10:01:00Z"},
            {"valid_until_utc": "2026-12-02T10:30:00Z"},
            {"max_password_failures": 11},
            {"label": "benign"},
        ):
            with self.subTest(changed=changed):
                with self.assertRaises(ValueError):
                    validate_record({**self.record, **changed})

    def test_no_finding_and_unavailable_detector_are_distinct(self):
        ids = [event["event_id"] for event in self.events]
        clear_rule = {**self.rule, "status": "no_match", "score": 0,
                      "evidence_event_ids": []}
        clear = fuse_ssh_results("OBS", clear_rule, self.ml, event_ids=ids)
        self.assertEqual("no_finding",
                         self.apply([self.record], rule=clear_rule,
                                    hybrid=clear)["status"])
        unavailable_rule = {**clear_rule, "status": "unavailable", "score": None}
        incomplete = fuse_ssh_results("OBS", unavailable_rule, self.ml,
                                      event_ids=ids)
        result = self.apply([self.record], rule=unavailable_rule,
                            hybrid=incomplete)
        self.assertEqual("incomplete", result["status"])
        self.assertEqual("unknown", result["priority"])
        unavailable_ml = {**self.ml, "status": "unavailable", "score": None,
                          "evidence_event_ids": []}
        rule_only = fuse_ssh_results("OBS", self.rule, unavailable_ml,
                                     event_ids=ids)
        result = self.apply([self.record], ml=unavailable_ml,
                            hybrid=rule_only)
        self.assertEqual("approved_matching", result["context_status"])
        self.assertEqual("needs_review", result["status"])
        self.assertEqual("finding", result["underlying_finding_status"])


if __name__ == "__main__":
    unittest.main()

"""Synthetic approval records for a policy that does not read labels."""

import unittest

from network_context_policy import apply_network_context


class NetworkContextPolicyTests(unittest.TestCase):
    def setUp(self):
        self.events = [
            {
                "event_id": f"NETSRC-X#L{n}",
                "event_time_utc": f"2026-11-30T10:00:0{n}Z",
                "network": {"orig_ip": "127.0.0.1", "resp_ip": "127.0.0.1",
                            "resp_port": 30000 + n},
            }
            for n in (1, 2, 3)
        ]
        self.rule = {
            "result_id": "N:rule", "observation_id": "N", "status": "matched",
            "evidence_event_ids": [event["event_id"] for event in self.events],
        }
        self.ml = {
            "result_id": "N:ml", "observation_id": "N", "status": "no_match",
            "evidence_event_ids": [],
        }
        self.approval = {
            "schema_version": 1, "context_id": "CHANGE-42",
            "source_ref": "change-record:CHANGE-42", "approved_by": "lab-operator",
            "valid_from_utc": "2026-11-30T10:00:00Z",
            "valid_until_utc": "2026-11-30T10:01:00Z",
            "orig_ip": "127.0.0.1", "resp_ip": "127.0.0.1",
            "port_low": 30001, "port_high": 30003,
        }

    def test_missing_context_keeps_matched_rule_for_review(self):
        result = apply_network_context("N", self.events, self.rule, self.ml)
        self.assertEqual("context_unavailable", result["context_status"])
        self.assertEqual("needs_review", result["status"])
        self.assertEqual(self.rule["evidence_event_ids"], result["evidence_event_ids"])
        self.assertIsNone(result["context_ref"])

    def test_no_match_and_unavailable_are_distinct(self):
        clear_rule = dict(self.rule, status="no_match", evidence_event_ids=[])
        clear = apply_network_context("N", self.events, clear_rule, self.ml)
        self.assertEqual("no_finding", clear["status"])
        missing_ml = dict(self.ml, status="unavailable")
        incomplete = apply_network_context("N", self.events, self.rule, missing_ml)
        self.assertEqual("incomplete", incomplete["status"])
        self.assertEqual("unknown", incomplete["priority"])

    def test_matching_approval_marks_expected_but_preserves_rule(self):
        result = apply_network_context("N", self.events, self.rule, self.ml,
                                       self.approval)
        self.assertEqual("approved_matching", result["context_status"])
        self.assertEqual("expected_authorized_activity", result["status"])
        self.assertEqual("change-record:CHANGE-42", result["context_ref"])
        self.assertEqual("matched", self.rule["status"])

    def test_partial_or_wrong_approval_does_not_apply(self):
        for changed in (
            {"port_high": 30002},
            {"resp_ip": "127.0.0.2"},
            {"valid_until_utc": "2026-11-30T10:00:03Z"},
        ):
            with self.subTest(changed=changed):
                result = apply_network_context(
                    "N", self.events, self.rule, self.ml,
                    {**self.approval, **changed},
                )
                self.assertEqual("context_mismatch", result["context_status"])
                self.assertEqual("needs_review", result["status"])
                self.assertIsNone(result["context_ref"])
        with self.assertRaisesRegex(ValueError, "incomplete"):
            apply_network_context("N", self.events, self.rule, self.ml,
                                  {"context_id": "incomplete"})


if __name__ == "__main__":
    unittest.main()

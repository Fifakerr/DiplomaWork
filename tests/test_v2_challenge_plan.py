"""Pre-capture checks; no held-out detector replay or label comparison."""

import json
import tempfile
import unittest
from pathlib import Path

from capture_network_holdout import validate_plan as validate_network_plan
from capture_ssh_lab import validate_plan as validate_ssh_plan
from evaluate_v2_challenge_once import CASE_IDS, ROOT, SPECS, join_review
from evaluate_v2_challenge_once import select_context, verify_freeze
from network_context_policy import validate_approval
from prototype_contracts import utc_time


class V2ChallengePlanningTests(unittest.TestCase):
    def test_plans_and_schedule_precede_capture(self):
        ssh = json.loads((ROOT / "plans/ssh-holdout-20261201-run01.json").read_text())
        network = json.loads((ROOT / "plans/network-holdout-20261201-run01.json").read_text())
        schedule = json.loads((ROOT / "plans/approved_network_activity_2026-12-01.json").read_text())
        self.assertEqual("held_out_test", validate_ssh_plan(ssh))
        self.assertEqual("20261201", validate_network_plan(network))
        self.assertEqual(5, len(ssh["episodes"]))
        self.assertEqual(5, len(network["episodes"]))
        self.assertEqual(58, sum(item["count"] for item in network["episodes"]))
        self.assertEqual(2, len(schedule["approvals"]))
        for approval in schedule["approvals"]:
            validate_approval(approval)
            self.assertLess(utc_time(schedule["prepared_at_utc"]),
                            utc_time(approval["valid_from_utc"]))
        verify_freeze(ROOT)

    def test_context_selection_uses_traffic_not_case_id(self):
        schedule = json.loads((ROOT / "plans/approved_network_activity_2026-12-01.json").read_text())
        approvals = schedule["approvals"]
        rule = {"result_id": "X:rule", "observation_id": "X",
                "status": "matched", "evidence_event_ids": ["NET#L1"]}
        ml = {"result_id": "X:ml", "observation_id": "X",
              "status": "no_match", "evidence_event_ids": []}
        event = {"event_id": "NET#L1", "event_time_utc": "2026-12-01T14:05:00Z",
                 "network": {"orig_ip": "127.0.0.1", "resp_ip": "127.0.0.1",
                             "resp_port": 32400}}
        matched = select_context("X", [event], rule, ml, approvals)
        self.assertEqual("lab-schedule:CTX-V2-FAST", matched["context_ref"])
        self.assertEqual("expected_authorized_activity", matched["status"])
        slow = dict(event, network={**event["network"], "resp_port": 32500})
        self.assertEqual("lab-schedule:CTX-V2-SLOW",
                         select_context("X", [slow], rule, ml, approvals)["context_ref"])
        unscheduled = dict(event, network={**event["network"], "resp_port": 32600})
        result = select_context("X", [unscheduled], rule, ml, approvals)
        self.assertEqual("context_unavailable", result["context_status"])
        self.assertEqual("needs_review", result["status"])
        late = dict(event, event_time_utc="2026-12-01T18:00:00Z")
        self.assertEqual("context_unavailable",
                         select_context("X", [late], rule, ml, approvals)["context_status"])
        with self.assertRaisesRegex(ValueError, "multiple approval"):
            select_context("X", [event], rule, ml, [approvals[0], approvals[0]])

    def test_review_join_and_confusion_use_only_complete_agreed_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixtures = root / "tests/fixtures"
            fixtures.mkdir(parents=True)
            truth = {case_id: ("simulated_attack" if case_id.endswith("E") else "benign")
                     for case_id in CASE_IDS}
            for group_id, manifest_name, labels_name, modality in SPECS:
                ids = [case_id for case_id in CASE_IDS
                       if case_id.startswith("S2" if modality == "ssh" else "N2")]
                (fixtures / manifest_name).write_text(json.dumps({
                    "group_id": group_id,
                    "episodes": [{"end_utc": "2026-12-01T14:00:00Z"} for _ in ids],
                }))
                (fixtures / labels_name).write_text(json.dumps({
                    "group_id": group_id, "labels": {case_id: truth[case_id] for case_id in ids},
                }))
            (fixtures / "v2_challenge_second_review_2026-12-01.json").write_text(
                json.dumps({"provenance": "synthetic test", "reviews": [
                    {"case_id": case_id,
                     "label": "uncertain" if case_id == "N2-D" else truth[case_id],
                     "basis": "synthetic basis", "reviewer_id": "test-reviewer",
                     "reviewed_at_utc": "2026-12-01T15:00:00Z"}
                    for case_id in CASE_IDS
                ]}), encoding="utf-8",
            )
            scored = []
            for case_id in CASE_IDS:
                matched = case_id.endswith("E")
                row = {
                    "case_id": case_id,
                    "modality": "ssh" if case_id.startswith("S2") else "network",
                    "rule": {"status": "matched" if matched else "no_match"},
                    "ml": {"status": "no_match"},
                }
                if row["modality"] == "ssh":
                    row.update({
                        "hybrid": {"status": "finding" if matched else "no_finding"},
                        "v2_rule": {"status": "matched" if matched else "no_match"},
                        "v2_ml": {"status": "no_match"},
                        "v2_hybrid": {"status": "finding" if matched else "no_finding"},
                    })
                else:
                    row["context"] = {"status": "needs_review" if matched else "no_finding"}
                scored.append(row)
            result = join_review(root, scored)
            self.assertEqual(5, result["summary"]["ssh"]["included"])
            self.assertEqual(4, result["summary"]["network"]["included"])
            self.assertEqual(1, result["summary"]["network"]["excluded"])
            self.assertEqual({"TP": 1, "FP": 0, "TN": 4, "FN": 0},
                             result["summary"]["ssh"]["detectors"]["v2_rule"])
            self.assertEqual({"TP": 0, "FP": 0, "TN": 3, "FN": 1},
                             result["summary"]["network"]["detectors"]["ml"])


if __name__ == "__main__":
    unittest.main()

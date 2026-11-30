"""Regression checks for the frozen offline network candidate replay."""

import json
import unittest

from network_first_candidate import ROOT, build_prototype, render_html


class NetworkCandidateIntegration(unittest.TestCase):
    def test_replay_matches_committed_rule_and_candidate_artifacts(self):
        result = build_prototype(ROOT)
        output_dir = ROOT / "demo/network_first_candidate"
        for name in ("model", "findings", "evaluation"):
            saved = json.loads((output_dir / f"{name}.json").read_text(encoding="utf-8"))
            self.assertEqual(saved, result[name])
        report = (output_dir / "report.html").read_text(encoding="utf-8")
        self.assertEqual(report, render_html(result["findings"]))

        model = result["model"]
        findings = result["findings"]
        rows = findings["observations"]
        self.assertEqual(8, len(model["training_observation_ids"]))
        self.assertEqual({"construction_only": 3, "reviewer_agreed": 5},
                         model["training_label_provenance_counts"])
        self.assertTrue(all(item.startswith(("ND01-", "ND02-"))
                            for item in model["training_observation_ids"]))
        self.assertEqual(14, len(rows))
        self.assertEqual(6, sum(row["split"] == "validation" for row in rows))

        expected_rules = {}
        for filename in ("network_dev_rule.json", "network_nd02_rule.json",
                         "network_nd03_rule.json"):
            saved = json.loads((ROOT / "demo" / filename).read_text(encoding="utf-8"))
            expected_rules.update({row["observation_id"]: row
                                   for row in saved["observations"]})
        self.assertEqual(set(expected_rules), {row["observation_id"] for row in rows})
        for row in rows:
            observation_id = row["observation_id"]
            frozen = expected_rules[observation_id]
            self.assertEqual(frozen["rule_result"], row["rule_result"])
            self.assertEqual(frozen["events"], row["events"])
            self.assertEqual("no_match", row["ml_result"]["status"])
            self.assertEqual(model["model_id"], row["ml_result"]["detector_version"])
            event_ids = {event["event_id"] for event in row["events"]}
            self.assertEqual(event_ids, set(row["ml_result"]["evidence_event_ids"]))
            self.assertLessEqual(set(row["rule_result"]["evidence_event_ids"]), event_ids)
            source_lines = (ROOT / row["source"]).read_text(encoding="utf-8").splitlines()
            for event in row["events"]:
                line_number = int(event["event_id"].split("#L", 1)[1])
                self.assertEqual(event["event_id"], event["raw_ref"])
                self.assertEqual(json.loads(source_lines[line_number - 1])["uid"],
                                 event["network"]["zeek_uid"])

        self.assertEqual(7, sum(row["disagreement"] for row in rows))
        self.assertEqual(7, sum(row["rule_result"]["status"] == "matched" for row in rows))
        finding_text = json.dumps(findings)
        for label_field in ("scenario_label", "simulated_attack", "benign_unusual"):
            self.assertNotIn(label_field, finding_text)
        self.assertNotIn("simulated_attack", report)
        self.assertNotIn("benign_unusual", report)
        self.assertEqual(14, len(result["evaluation"]["episodes"]))


if __name__ == "__main__":
    unittest.main()

import json
import unittest
from pathlib import Path

from ssh_auth_features import FEATURE_NAMES, load_episode_observation
from ssh_auth_ml import fit_candidate, score_candidate
from ssh_hybrid import fuse_ssh_results
from ssh_first_prototype import fit_training_model


ROOT = Path(__file__).resolve().parents[1]


class FirstPrototypeUnits(unittest.TestCase):
    def test_real_training_selection_excludes_validation_and_synthetic(self):
        model = fit_training_model(ROOT)
        self.assertEqual(9, len(model["training_episode_ids"]))
        self.assertTrue(all("run03" not in episode_id
                            and "paired" not in episode_id
                            and "synthetic" not in episode_id
                            for episode_id in model["training_episode_ids"]))
        self.assertEqual(9, len(model["training_source_sha256"]))

    def test_features_use_window_and_connection_count_without_labels(self):
        manifest = json.loads((ROOT / "tests/fixtures/episodes_manifest.json").read_text())
        episode = next(item for item in manifest["episodes"]
                       if item["episode_id"] == "synthetic_benign_three_typos")
        observation = load_episode_observation(episode, root=ROOT)
        self.assertEqual({
            "failure_count_5m": 3,
            "failure_span_seconds": 120.0,
            "last_failure_gap_seconds": 60.0,
            "distinct_connection_count_5m": 4,
        }, observation["feature_values"])
        self.assertEqual(4, len(observation["feature_evidence_ids"]))
        self.assertNotIn("label", observation)

    def test_model_fit_is_deterministic_and_uses_frozen_feature_schema(self):
        def example(name, count, target):
            return {
                "episode_id": name,
                "features": dict(zip(FEATURE_NAMES, (count, count * 2, 2, count + 1))),
                "target": target,
                "source_sha256": name * 8,
            }
        data = [example("a", 0, 0), example("b", 1, 0),
                example("c", 3, 1), example("d", 4, 1)]
        model = fit_candidate(data)
        self.assertEqual(model, fit_candidate(list(reversed(data))))
        self.assertLess(score_candidate(model, data[0]["features"]), 0.5)
        self.assertGreater(score_candidate(model, data[-1]["features"]), 0.5)
        self.assertEqual(["a", "b", "c", "d"], model["training_episode_ids"])
        with self.assertRaisesRegex(ValueError, "feature names"):
            score_candidate(model, {"failure_count_5m": 3})

    def test_unavailable_ml_does_not_cancel_mandatory_rule(self):
        common = {
            "observation_id": "OBS-1", "case_type": "authentication",
            "window_start_utc": "2026-11-24T10:00:00Z",
            "window_end_utc": "2026-11-24T10:05:00Z",
        }
        rule = {
            **common, "result_id": "OBS-1:rule", "detector_id": "ssh_rule",
            "detector_version": "rule-v1", "status": "matched",
            "score_type": "boolean", "score": 1,
            "evidence_event_ids": ["SRC-1#L2"],
        }
        unavailable_ml = {
            **common, "result_id": "OBS-1:ml", "detector_id": "ssh_ml",
            "detector_version": "model-v1", "status": "unavailable",
            "score_type": "candidate_score", "score": None,
            "evidence_event_ids": [],
        }
        fused = fuse_ssh_results(
            "OBS-1", rule, unavailable_ml, event_ids={"SRC-1#L2"}
        )
        self.assertEqual("finding", fused["status"])
        self.assertEqual("medium", fused["priority"])
        self.assertIn("ml_unavailable", fused["reason_codes"])
        self.assertEqual(["SRC-1#L2"], fused["evidence_event_ids"])
        no_rule = dict(rule, status="no_match", score=0, evidence_event_ids=[])
        incomplete = fuse_ssh_results(
            "OBS-1", no_rule, unavailable_ml, event_ids={"SRC-1#L2"}
        )
        self.assertEqual("incomplete", incomplete["status"])
        self.assertEqual("unknown", incomplete["priority"])

    def test_fusion_records_either_direction_of_disagreement(self):
        common = {
            "observation_id": "OBS-2", "case_type": "authentication",
            "window_start_utc": "2026-11-24T10:00:00Z",
            "window_end_utc": "2026-11-24T10:05:00Z",
        }
        rule = {
            **common, "result_id": "OBS-2:rule", "detector_id": "ssh_rule",
            "detector_version": "rule-v1", "status": "matched",
            "score_type": "boolean", "score": 1,
            "evidence_event_ids": ["SRC-2#L1", "SRC-2#L2"],
        }
        ml = {
            **common, "result_id": "OBS-2:ml", "detector_id": "ssh_ml",
            "detector_version": "model-v1", "status": "no_match",
            "score_type": "candidate_score", "score": 0.2,
            "evidence_event_ids": ["SRC-2#L2"],
        }
        event_ids = {"SRC-2#L1", "SRC-2#L2"}
        rule_only = fuse_ssh_results("OBS-2", rule, ml, event_ids=event_ids)
        self.assertEqual("finding", rule_only["status"])
        self.assertEqual("medium", rule_only["priority"])
        self.assertTrue(rule_only["disagreement"])
        self.assertIn("ml_no_match", rule_only["reason_codes"])
        self.assertEqual(["SRC-2#L1", "SRC-2#L2"],
                         rule_only["evidence_event_ids"])

        rule_no_match = dict(rule, status="no_match", score=0,
                             evidence_event_ids=[])
        ml_match = dict(ml, status="matched", score=0.8)
        ml_only = fuse_ssh_results(
            "OBS-2", rule_no_match, ml_match, event_ids=event_ids
        )
        self.assertEqual("finding", ml_only["status"])
        self.assertEqual("medium", ml_only["priority"])
        self.assertTrue(ml_only["disagreement"])
        self.assertIn("rule_no_match", ml_only["reason_codes"])
        self.assertEqual(["SRC-2#L2"], ml_only["evidence_event_ids"])


if __name__ == "__main__":
    unittest.main()

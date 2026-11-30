import json
import math
import shutil
import tempfile
import unittest
from pathlib import Path

from network_features import FEATURE_NAMES
from network_first_candidate import ROOT, fit_training_model
from network_ml import fit_candidate, score_candidate


def features(value):
    return dict(zip(FEATURE_NAMES, (
        value + 1, value + 1, 1.0, value / 4,
        value + 0.5, value + 0.1,
    )))


class NetworkCandidateUnits(unittest.TestCase):
    def test_logistic_fit_is_deterministic_and_schema_checked(self):
        rows = [
            {"observation_id": name, "group_id": "toy", "target": target,
             "source_sha256": "a" * 64, "label_provenance": "reviewer_agreed",
             "features": features(value)}
            for name, value, target in (
                ("a", 0, 0), ("b", 1, 0), ("c", 3, 1), ("d", 4, 1)
            )
        ]
        model = fit_candidate(rows, feature_set_version="toy-v1")
        self.assertEqual(model, fit_candidate(list(reversed(rows)),
                                               feature_set_version="toy-v1"))
        self.assertLess(score_candidate(model, features(0),
                                        feature_set_version="toy-v1"),
                        score_candidate(model, features(4),
                                        feature_set_version="toy-v1"))
        self.assertEqual(4, len(model["training_observation_ids"]))
        with self.assertRaisesRegex(ValueError, "feature-set version"):
            score_candidate(model, features(0), feature_set_version="other")
        with self.assertRaisesRegex(ValueError, "feature names"):
            score_candidate(model, {"connection_count": 1},
                            feature_set_version="toy-v1")
        invalid = features(0)
        invalid["event_span_seconds"] = math.inf
        with self.assertRaisesRegex(ValueError, "invalid network feature"):
            score_candidate(model, invalid, feature_set_version="toy-v1")

    def test_training_reads_only_development_sources_and_review_records(self):
        expected = ["ND01-A", "ND01-B", "ND01-C", "ND02-A", "ND02-B",
                    "ND02-C", "ND02-D", "ND02-E"]
        model = fit_training_model(ROOT)
        self.assertEqual(expected, model["training_observation_ids"])
        self.assertEqual({"construction_only": 3, "reviewer_agreed": 5},
                         model["training_label_provenance_counts"])
        self.assertTrue(all(not item.startswith("ND03-") for item in expected))
        names = (
            "network_dev_episodes_2026-11-27.json",
            "network_dev_zeek_conn_2026-11-27.jsonl",
            "network_dev_scenario_labels_2026-11-27.json",
            "network_nd02_episodes_2026-11-27.json",
            "network_nd02_zeek_conn_2026-11-27.jsonl",
            "network_nd02_scenario_labels_2026-11-27.json",
            "network_nd02_second_review_2026-11-28.json",
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture_dir = root / "tests/fixtures"
            fixture_dir.mkdir(parents=True)
            for name in names:
                shutil.copyfile(ROOT / "tests/fixtures" / name,
                                fixture_dir / name)
            self.assertEqual(model, fit_training_model(root))
            review_path = fixture_dir / "network_nd02_second_review_2026-11-28.json"
            review = json.loads(review_path.read_text(encoding="utf-8"))
            review["reviews"][0]["label"] = "simulated_attack"
            review_path.write_text(json.dumps(review), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "disputed second review"):
                fit_training_model(root)


if __name__ == "__main__":
    unittest.main()

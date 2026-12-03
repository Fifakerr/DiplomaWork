"""Keep v3 network behavior training separate from opened intent labels."""

import unittest

from network_features import FEATURE_NAMES
from network_v3_behavior import fit_behavior_candidate, score_behavior_candidate


def row(group, index, behavior):
    count = 25 if behavior == "service_traffic" else 30 if behavior == "mixed_traffic" else 7 + index
    values = (count, 2 if behavior == "service_traffic" else 8,
              2 / count if behavior == "service_traffic" else 8 / count,
              0 if behavior == "service_traffic" else 0.2 if behavior == "mixed_traffic" else 1,
              1.0 + index, 0.1 + index / 10)
    return {"observation_id": f"{group}-case{index}", "group_id": group,
            "source_sha256": "a" * 64,
            "features": dict(zip(FEATURE_NAMES, values)), "behavior_label": behavior}


class NetworkV3BehaviorTests(unittest.TestCase):
    def setUp(self):
        self.rows = [row(f"network-dev-20261203-run{run:02}", index,
                         ("service_traffic", "mixed_traffic", "port_sweep", "port_sweep", "port_sweep")[index])
                     for run in (1, 3) for index in range(5)]

    def test_fit_is_deterministic_and_targets_behavior(self):
        model = fit_behavior_candidate(self.rows)
        self.assertEqual(model, fit_behavior_candidate(list(reversed(self.rows))))
        self.assertEqual("rejected_only_consecutive_port_sweep", model["target_definition"])
        self.assertEqual({"service_traffic": 0, "mixed_traffic": 0, "port_sweep": 1},
                         model["target_classes"])
        self.assertEqual(0.5, model["match_threshold"])
        self.assertEqual(10, len(model["training_observation_ids"]))
        self.assertTrue(0 <= score_behavior_candidate(model, self.rows[0]["features"]) <= 1)

    def test_other_groups_and_intent_fields_cannot_enter_fit(self):
        rows = [dict(item) for item in self.rows]
        rows[0]["group_id"] = "network-holdout-20261201-run01"
        with self.assertRaisesRegex(ValueError, "registered development"):
            fit_behavior_candidate(rows)
        rows = [dict(item) for item in self.rows]
        rows[0]["intent_label"] = "simulated_attack"
        with self.assertRaisesRegex(ValueError, "unintended fields"):
            fit_behavior_candidate(rows)


if __name__ == "__main__":
    unittest.main()

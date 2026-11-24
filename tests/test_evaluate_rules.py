import json
import subprocess
import sys
import unittest

from evaluate_rules import (
    LABELS_PATH,
    MANIFEST_PATH,
    PROJECT_ROOT,
    REGISTER_PATH,
    evaluate_episodes,
)


class EpisodeEvaluationTests(unittest.TestCase):
    def test_lab_and_synthetic_episodes_keep_labels_and_evidence_separate(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
        register = json.loads(REGISTER_PATH.read_text(encoding="utf-8"))
        results = evaluate_episodes(manifest, labels, register)

        self.assertEqual(
            [
                "benign", "benign_unusual", "simulated_attack",
                "benign_unusual", "simulated_attack",
                "benign_unusual", "simulated_attack",
                "benign", "simulated_attack",
                "benign_unusual", "simulated_attack",
                "benign_unusual", "simulated_attack",
                "benign", "simulated_attack",
            ],
            [result["label"] for result in results],
        )
        self.assertEqual(
            ["controlled_lab"] * 3 + ["synthetic"] * 2 + ["controlled_lab"] * 10,
            [result["sample_kind"] for result in results],
        )
        self.assertEqual(
            ["development"] * 9 + ["validation"] * 2 + ["development"] * 2 + ["validation"] * 2,
            [result["split"] for result in results],
        )
        self.assertEqual(
            ["agreed"] * 13 + ["pending"] * 2,
            [result["review_status"] for result in results],
        )
        self.assertEqual([0, 0, 1, 1, 0, 1, 0, 0, 1, 1, 0, 0, 1, 0, 1], [result["finding_count"] for result in results])
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_2026-11-17.log#L{number}" for number in (2, 4, 6, 9)],
            results[2]["evidence_event_ids"],
        )
        self.assertEqual(
            [f"tests/fixtures/benign_three_typos_then_success.log#L{number}" for number in (1, 2, 3, 4)],
            results[3]["evidence_event_ids"],
        )
        self.assertEqual([], results[4]["evidence_event_ids"])
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_benign_three_2026-11-22.log#L{number}" for number in (5, 6, 8, 11)],
            results[5]["evidence_event_ids"],
        )
        self.assertEqual([], results[6]["evidence_event_ids"])
        self.assertEqual([], results[7]["evidence_event_ids"])
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_run02_attack_three_2026-11-22.log#L{number}" for number in (2, 5, 8, 10)],
            results[8]["evidence_event_ids"],
        )
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_run03_benign_three_2026-11-22.log#L{number}" for number in (3, 6, 9, 11)],
            results[9]["evidence_event_ids"],
        )
        self.assertEqual([], results[10]["evidence_event_ids"])
        self.assertEqual([], results[11]["evidence_event_ids"])
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_run04_attack_three_2026-11-22.log#L{number}" for number in (2, 6, 10, 12)],
            results[12]["evidence_event_ids"],
        )
        self.assertEqual([], results[13]["evidence_event_ids"])
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_paired_attack_three_2026-11-24.log#L{number}" for number in (2, 5, 8, 10)],
            results[14]["evidence_event_ids"],
        )
        count_keys = ("line_count", "event_count", "skipped_count")
        self.assertEqual((13, 4, 9), tuple(results[5][key] for key in count_keys))
        self.assertEqual((12, 3, 9), tuple(results[6][key] for key in count_keys))
        self.assertEqual((7, 2, 5), tuple(results[7][key] for key in count_keys))
        self.assertEqual((12, 4, 8), tuple(results[8][key] for key in count_keys))
        self.assertEqual((13, 4, 9), tuple(results[9][key] for key in count_keys))
        self.assertEqual((10, 3, 7), tuple(results[10][key] for key in count_keys))
        self.assertEqual((10, 3, 7), tuple(results[11][key] for key in count_keys))
        self.assertEqual((14, 4, 10), tuple(results[12][key] for key in count_keys))
        self.assertEqual((6, 2, 4), tuple(results[13][key] for key in count_keys))
        self.assertEqual((12, 4, 8), tuple(results[14][key] for key in count_keys))

    def test_missing_label_cannot_be_treated_as_benign(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        register = json.loads(REGISTER_PATH.read_text(encoding="utf-8"))

        with self.assertRaisesRegex(ValueError, "missing initial scenario label"):
            evaluate_episodes(manifest, {}, register)

    def test_episode_bounds_must_cover_events(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
        register = json.loads(REGISTER_PATH.read_text(encoding="utf-8"))
        manifest["episodes"][0]["end_utc"] = "2026-11-17T18:27:25Z"

        with self.assertRaisesRegex(ValueError, "event outside episode bounds"):
            evaluate_episodes(manifest, labels, register)

    def test_capture_group_cannot_cross_splits(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
        register = json.loads(REGISTER_PATH.read_text(encoding="utf-8"))
        register["episodes"][1]["split"] = "held_out_test"

        with self.assertRaisesRegex(ValueError, "capture group crosses splits"):
            evaluate_episodes(manifest, labels, register)

    def test_register_rejects_split_that_disagrees_with_policy(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
        register = json.loads(REGISTER_PATH.read_text(encoding="utf-8"))
        register["episodes"][0]["group_id"] = "ssh-20261122-run03"

        with self.assertRaisesRegex(ValueError, "split does not match policy"):
            evaluate_episodes(manifest, labels, register)

    def test_second_review_is_reported_without_overwriting_initial_label(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
        register = json.loads(REGISTER_PATH.read_text(encoding="utf-8"))
        register["episodes"][0]["second_review"] = {
            "reviewer_id": "test-reviewer",
            "reviewed_at_utc": "2026-11-22T12:00:00Z",
            "label": "uncertain",
            "basis": "Test disagreement",
        }

        results = evaluate_episodes(manifest, labels, register)

        self.assertEqual("benign", results[0]["label"])
        self.assertEqual("disputed", results[0]["review_status"])

    def test_cli_table_displays_empty_evidence_readably(self):
        result = subprocess.run(
            [sys.executable, "-B", str(PROJECT_ROOT / "evaluate_rules.py")],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn(
            "| lab_ssh_one_failure_2026-11-17 | controlled_lab | development | agreed | benign | 2 / 3 | 0 | none |",
            result.stdout,
        )
        self.assertIn("lab_ssh_2026-11-17.log#L9", result.stdout)
        self.assertIn(
            "| synthetic_attack_two_failures | synthetic | development | agreed | simulated_attack | 3 / 0 | 0 | none |",
            result.stdout,
        )
        self.assertIn(
            "| lab_ssh_attack_two_2026-11-22 | controlled_lab | development | agreed | simulated_attack | 3 / 9 | 0 | none |",
            result.stdout,
        )


if __name__ == "__main__":
    unittest.main()

import json
import subprocess
import sys
import unittest

from evaluate_rules import LABELS_PATH, MANIFEST_PATH, PROJECT_ROOT, evaluate_episodes


class EpisodeEvaluationTests(unittest.TestCase):
    def test_lab_and_synthetic_episodes_keep_labels_and_evidence_separate(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
        results = evaluate_episodes(manifest, labels)

        self.assertEqual(
            ["benign", "benign_unusual", "simulated_attack", "benign_unusual", "simulated_attack"],
            [result["label"] for result in results],
        )
        self.assertEqual(
            ["controlled_lab"] * 3 + ["synthetic"] * 2,
            [result["sample_kind"] for result in results],
        )
        self.assertEqual([0, 0, 1, 1, 0], [result["finding_count"] for result in results])
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_2026-11-17.log#L{number}" for number in (2, 4, 6, 9)],
            results[2]["evidence_event_ids"],
        )
        self.assertEqual(
            [f"tests/fixtures/benign_three_typos_then_success.log#L{number}" for number in (1, 2, 3, 4)],
            results[3]["evidence_event_ids"],
        )
        self.assertEqual([], results[4]["evidence_event_ids"])

    def test_missing_label_cannot_be_treated_as_benign(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

        with self.assertRaisesRegex(ValueError, "missing independent label"):
            evaluate_episodes(manifest, {})

    def test_episode_bounds_must_cover_events(self):
        manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
        manifest["episodes"][0]["end_utc"] = "2026-11-17T18:27:25Z"

        with self.assertRaisesRegex(ValueError, "event outside episode bounds"):
            evaluate_episodes(manifest, labels)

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
            "| lab_ssh_one_failure_2026-11-17 | controlled_lab | benign | 2 / 3 | 0 | none |",
            result.stdout,
        )
        self.assertIn("lab_ssh_2026-11-17.log#L9", result.stdout)
        self.assertIn(
            "| synthetic_attack_two_failures | synthetic | simulated_attack | 3 / 0 | 0 | none |",
            result.stdout,
        )


if __name__ == "__main__":
    unittest.main()

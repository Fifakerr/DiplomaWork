import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from evaluate_rules import evaluate_episodes
from ssh_first_prototype import ROOT, build_prototype, render_html


class FirstPrototypeIntegrationTests(unittest.TestCase):
    def test_end_to_end_outputs_keep_labels_and_source_paths_separate(self):
        result = build_prototype(ROOT)
        findings = result["findings"]
        evaluation = result["evaluation"]
        sources = result["source_map"]["sources"]
        self.assertEqual(15, len(findings["observations"]))
        self.assertEqual(15, len(evaluation["episodes"]))
        self.assertEqual(15, len(sources))
        self.assertEqual(9, len(result["model"]["training_episode_ids"]))
        self.assertEqual(0, evaluation["held_out_count"])
        source_by_id = {item["source_id"]: item for item in sources}
        for row in findings["observations"]:
            source = source_by_id[row["source_id"]]
            source_path = (ROOT / source["source"]).resolve()
            self.assertTrue(source_path.is_relative_to(ROOT / "tests" / "fixtures"))
            source_bytes = source_path.read_bytes()
            source_lines = source_bytes.decode("utf-8").splitlines()
            self.assertEqual(hashlib.sha256(source_bytes).hexdigest(),
                             source["source_sha256"])
            event_ids = {event["event_id"] for event in row["events"]}
            self.assertEqual(row["source_sha256"], source["source_sha256"])
            self.assertEqual(
                row["source_line_count"], len(row["events"]) + len(row["skipped_raw_refs"])
            )
            for detector in ("rule_result", "ml_result", "hybrid_result"):
                self.assertTrue(set(row[detector]["evidence_event_ids"]) <= event_ids)
            for event in row["events"]:
                self.assertIsNone(event["ingest_time_utc"])
                self.assertTrue(event["raw_ref"].startswith(row["source_id"] + "#L"))
                line_number = int(event["raw_ref"].rsplit("#L", 1)[1])
                self.assertGreaterEqual(line_number, 1)
                self.assertLessEqual(line_number, len(source_lines))
                self.assertIn("sshd", source_lines[line_number - 1])
        analyst_json = json.dumps(findings)
        html = render_html(findings, result["internal_observations"])
        for text in (analyst_json, html):
            self.assertNotIn("simulated_attack", text)
            self.assertNotIn("benign_unusual", text)
            self.assertNotIn("tests/fixtures/", text)
        self.assertIn("SSH hybrid prototype", html)
        self.assertIn("<table>", html)

    def test_rule_adapter_matches_prior_baseline_per_episode(self):
        result = build_prototype(ROOT)
        fixtures = ROOT / "tests" / "fixtures"
        baseline = evaluate_episodes(
            json.loads((fixtures / "episodes_manifest.json").read_text()),
            json.loads((fixtures / "scenario_labels.json").read_text()),
            json.loads((fixtures / "evaluation_register.json").read_text()),
        )
        finding_by_observation = {
            row["observation_id"]: row for row in result["findings"]["observations"]
        }
        for baseline_row, eval_row in zip(baseline, result["evaluation"]["episodes"]):
            finding = finding_by_observation[eval_row["observation_id"]]
            expected = "matched" if baseline_row["finding_count"] else "no_match"
            self.assertEqual(expected, finding["rule_result"]["status"])

    def test_one_command_writes_all_reproducible_artifacts(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "demo"
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "ssh_first_prototype.py"),
                 "--output-dir", str(output)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("Scored 15 observations", result.stdout)
            self.assertEqual(
                {"model.json", "findings.json", "source_map.json",
                 "evaluation.json", "report.html"},
                {path.name for path in output.iterdir()},
            )
            first = (output / "findings.json").read_bytes()
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "ssh_first_prototype.py"),
                 "--output-dir", str(output)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertEqual(first, (output / "findings.json").read_bytes())


if __name__ == "__main__":
    unittest.main()

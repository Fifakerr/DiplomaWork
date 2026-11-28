import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from replay_network import ROOT, replay


class NetworkReplayTests(unittest.TestCase):
    def test_complete_real_zeek_sample_has_expected_rule_behavior(self):
        result = replay()
        self.assertEqual(57, result["source_line_count"])
        self.assertEqual([], result["skipped_raw_refs"])
        self.assertEqual([], result["unassigned_event_ids"])
        self.assertEqual(8, result["rule_threshold"])
        self.assertEqual(30, result["rule_window_seconds"])
        self.assertEqual(
            [("ND01-A", 25, 1, "no_match"),
             ("ND01-B", 16, 16, "matched"),
             ("ND01-C", 16, 16, "matched")],
            [(row["observation_id"], row["connection_count"],
              row["distinct_destination_port_count"],
              row["rule_result"]["status"])
             for row in result["observations"]],
        )
        source_lines = (ROOT / result["source"]).read_text().splitlines()
        for row in result["observations"]:
            event_ids = {event["event_id"] for event in row["events"]}
            self.assertTrue(set(row["rule_result"]["evidence_event_ids"]) <= event_ids)
            for event in row["events"]:
                ref = event["raw_ref"]
                number = int(ref.rsplit("#L", 1)[1])
                self.assertLessEqual(number, len(source_lines))
                self.assertEqual(event["network"]["zeek_uid"],
                                 json.loads(source_lines[number - 1])["uid"])
                self.assertEqual("127.0.0.1", event["network"]["orig_ip"])
                self.assertEqual("127.0.0.1", event["network"]["resp_ip"])
        self.assertNotIn("simulated_attack", json.dumps(result))
        self.assertNotIn("benign_unusual", json.dumps(result))

    def test_nd02_varied_paces_keep_source_evidence_and_expected_boundary(self):
        manifest = ROOT / "tests/fixtures/network_nd02_episodes_2026-11-27.json"
        result = replay(manifest)
        self.assertEqual("network-dev-20261127-nd02-run01", result["group_id"])
        self.assertEqual(84, result["source_line_count"])
        self.assertEqual([], result["skipped_raw_refs"])
        self.assertEqual([], result["unassigned_event_ids"])
        self.assertEqual(
            [("ND02-A", 40, "no_match"),
             ("ND02-B", 10, "no_match"),
             ("ND02-C", 12, "matched"),
             ("ND02-D", 10, "no_match"),
             ("ND02-E", 12, "matched")],
            [(row["observation_id"], row["connection_count"],
              row["rule_result"]["status"])
             for row in result["observations"]],
        )
        for row in result["observations"]:
            event_ids = {event["event_id"] for event in row["events"]}
            self.assertTrue(set(row["rule_result"]["evidence_event_ids"]) <= event_ids)
            self.assertEqual(row["connection_count"], sum(row["conn_state_counts"].values()))
        self.assertNotIn("simulated_attack", json.dumps(result))
        self.assertNotIn("benign_unusual", json.dumps(result))

    def test_nd03_frozen_rule_on_separate_validation_group(self):
        manifest = ROOT / "tests/fixtures/network_nd03_episodes_2026-11-28.json"
        result = replay(manifest)
        self.assertEqual("validation", result["split"])
        self.assertEqual(71, result["source_line_count"])
        self.assertEqual([], result["skipped_raw_refs"])
        self.assertEqual([], result["unassigned_event_ids"])
        self.assertEqual(
            [("ND03-A", 25, "no_match"),
             ("ND03-B", 8, "matched"),
             ("ND03-C", 11, "matched"),
             ("ND03-D", 11, "matched"),
             ("ND03-E", 9, "no_match"),
             ("ND03-F", 7, "no_match")],
            [(row["observation_id"], row["connection_count"],
              row["rule_result"]["status"])
             for row in result["observations"]],
        )
        for row in result["observations"]:
            event_ids = {event["event_id"] for event in row["events"]}
            self.assertTrue(set(row["rule_result"]["evidence_event_ids"]) <= event_ids)
        self.assertNotIn("simulated_attack", json.dumps(result))
        self.assertNotIn("benign_unusual", json.dumps(result))

    def test_one_command_writes_label_free_output(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "network.json"
            run = subprocess.run(
                [sys.executable, "-B", str(ROOT / "replay_network.py"),
                 "--output", str(output)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(0, run.returncode, run.stderr)
            self.assertIn("ND01-B: 16 connections, 16 destination ports, matched",
                          run.stdout)
            self.assertEqual(replay(), json.loads(output.read_text()))


if __name__ == "__main__":
    unittest.main()

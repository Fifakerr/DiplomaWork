"""Checks for the read-only combined SSH and network demonstration."""

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from unified_offline_dashboard import (ROOT, _source_lines, _wazuh_source_lines,
                                       build_dashboard, render_html)


class Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.append(attributes["id"])
        if tag == "a" and attributes.get("href", "").startswith("#"):
            self.links.append(attributes["href"][1:])


class UnifiedOfflineDashboardTests(unittest.TestCase):
    def test_combined_view_keeps_detector_decisions_and_evidence(self):
        rows = build_dashboard(ROOT)
        page = render_html(rows)
        ssh = json.loads((ROOT / "demo/ssh_first_prototype/findings.json").read_text(encoding="utf-8"))
        network = json.loads((ROOT / "demo/network_first_candidate/findings.json").read_text(encoding="utf-8"))
        originals = {item["observation_id"]: item
                     for item in ssh["observations"] + network["observations"]}
        self.assertEqual(29, len(rows))
        self.assertEqual(15, sum(row["case_type"] == "authentication" for row in rows))
        self.assertEqual(14, sum(row["case_type"] == "network" for row in rows))
        self.assertEqual(116, sum(row["wazuh_result"]["alert_count"] for row in rows
                                  if row["wazuh_result"] is not None))
        self.assertEqual(set(originals), {row["observation_id"] for row in rows})
        for row in rows:
            original = originals[row["observation_id"]]
            for field in ("rule_result", "ml_result"):
                self.assertEqual(original[field], row[field])
            self.assertEqual(original.get("hybrid_result"), row["hybrid_result"])
            self.assertIn(f'id="case-{row["observation_id"]}"', page)
            self.assertIn(row["source_sha256"], page)
            for item in row["events"]:
                event_id = item["event"]["event_id"]
                self.assertIn(f'id="event-{row["observation_id"]}-{event_id}"', page)
            if row["case_type"] == "network":
                self.assertIsNone(row["hybrid_result"])
                self.assertIsNone(row["wazuh_result"])
            else:
                wazuh = row["wazuh_result"]
                self.assertEqual("4.14.11", wazuh["version"])
                for item in wazuh["lines"]:
                    self.assertIn(
                        f'id="wazuh-{row["observation_id"]}-{item["line_number"]}"', page
                    )
                    self.assertIn(item["record"]["raw_ref"], page)
        singleton = next(row for row in rows if row["source_sha256"].startswith("dba0a8e1af81"))
        self.assertEqual("no_match", singleton["rule_result"]["status"])
        self.assertEqual(4, singleton["wazuh_result"]["alert_count"])
        for forbidden in ("simulated_attack", "benign_unusual", "scenario_label",
                          "tests/fixtures/", "synthetic_attack_two_failures"):
            self.assertNotIn(forbidden, page)
        anchors = Anchors()
        anchors.feed(page)
        self.assertEqual(len(anchors.ids), len(set(anchors.ids)))
        self.assertLessEqual(set(anchors.links), set(anchors.ids))
        self.assertIn("Network fusion: not defined", page)
        self.assertIn("not an episode-level attack decision", page)
        self.assertIn("Wazuh logtest: unavailable for network observations", page)
        self.assertIn('id="case-filter"', page)
        self.assertIn('id="result-filter"', page)

    def test_source_hash_and_fixture_boundary_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "tests/fixtures/source.log"
            fixture.parent.mkdir(parents=True)
            fixture.write_bytes(b"example\n")
            digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
            self.assertEqual(["example"], _source_lines(root, "tests/fixtures/source.log", digest))
            fixture.write_bytes(b"changed\n")
            with self.assertRaisesRegex(ValueError, "hash changed"):
                _source_lines(root, "tests/fixtures/source.log", digest)
            with self.assertRaisesRegex(ValueError, "outside committed fixtures"):
                _source_lines(root, "../outside.log", digest)

    def test_wazuh_records_must_cover_verified_source_lines_in_order(self):
        source = {"source_id": "SRC-TEST", "source_sha256": "abc", "line_count": 2}
        record = lambda number: {"raw_ref": f"SRC-TEST#L{number}",
                                 "decoder": "sshd", "rule_id": "5760",
                                 "rule_level": 5, "rule_description": "failure",
                                 "alert_generated": True}
        snapshot = {**source, "records": [record(1), record(2)]}
        self.assertEqual(2, len(_wazuh_source_lines(snapshot, source, ["one", "two"])))
        snapshot["records"][1]["raw_ref"] = "SRC-TEST#L3"
        with self.assertRaisesRegex(ValueError, "source reference differs"):
            _wazuh_source_lines(snapshot, source, ["one", "two"])

    def test_one_command_writes_deterministic_html(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            command = [sys.executable, "-B", str(ROOT / "unified_offline_dashboard.py"),
                       "--output", str(output)]
            first = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(0, first.returncode, first.stderr)
            self.assertIn("Rendered 29 observations", first.stdout)
            expected = render_html(build_dashboard(ROOT))
            self.assertEqual(expected, output.read_text(encoding="utf-8"))
            second = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(0, second.returncode, second.stderr)
            self.assertEqual(expected, output.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

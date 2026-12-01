"""Integrity and label-isolation checks for the frozen challenge page."""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from html.parser import HTMLParser
from pathlib import Path

from v2_challenge_dashboard import (FINDINGS, NETWORK_MANIFEST, ROOT,
                                    SCHEDULE, SSH_MANIFEST, build_view,
                                    render_html)


class Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []

    def handle_starttag(self, tag, attrs):
        fields = dict(attrs)
        if "id" in fields:
            self.ids.append(fields["id"])
        if tag == "a" and fields.get("href", "").startswith("#"):
            self.links.append(fields["href"][1:])


def copy_label_free_inputs(root):
    snapshot = json.loads((ROOT / FINDINGS).read_text(encoding="utf-8"))
    paths = {FINDINGS, SSH_MANIFEST, NETWORK_MANIFEST, SCHEDULE,
             *(row["source"] for row in snapshot["cases"])}
    for name in paths:
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / name, target)


class V2ChallengeDashboardTests(unittest.TestCase):
    def test_ten_case_page_has_resolving_evidence_and_no_review_labels(self):
        snapshot, rows = build_view(ROOT)
        page = render_html(snapshot, rows)
        self.assertEqual(10, len(rows))
        self.assertEqual(5, sum(row["modality"] == "ssh" for row in rows))
        self.assertEqual(5, sum(row["modality"] == "network" for row in rows))
        self.assertIn('id="case-S2-B"', page)
        self.assertIn('id="line-N2-E-58"', page)
        self.assertIn('href="#line-S2-C-12"', page)
        self.assertIn("lab-schedule:CTX-V2-FAST", page)
        self.assertEqual(0, rows[1]["features"]["failure_count_5m"])
        self.assertEqual(1, rows[1]["ordered_features"]["failure_count_5m"])
        for forbidden in ("review_label", "construction_label", "reviewer_id",
                          "simulated_attack", "benign_unusual", "comparison.json",
                          "scenario_labels"):
            self.assertNotIn(forbidden, page)
        anchors = Anchors()
        anchors.feed(page)
        self.assertEqual(len(anchors.ids), len(set(anchors.ids)))
        self.assertLessEqual(set(anchors.links), set(anchors.ids))

    def test_page_builds_without_label_files_and_rejects_tampered_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            copy_label_free_inputs(root)
            self.assertEqual(10, len(build_view(root)[1]))
            source = root / "tests/fixtures/S2-A.log"
            source.write_bytes(source.read_bytes() + b"changed\n")
            with self.assertRaisesRegex(ValueError, "hash changed"):
                build_view(root)

    def test_one_command_reproduces_committed_page(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "report.html"
            command = [sys.executable, "-B", str(ROOT / "v2_challenge_dashboard.py"),
                       "--output", str(output)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("Rendered 10 frozen challenge cases", result.stdout)
            expected = render_html(*build_view(ROOT))
            self.assertEqual(expected, output.read_text(encoding="utf-8"))
            self.assertEqual(expected, (ROOT / "demo/v2_challenge_2026-12-01/report.html")
                             .read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

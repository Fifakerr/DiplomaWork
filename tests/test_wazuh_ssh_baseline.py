"""Check Wazuh source provenance and keep event alerts distinct from decisions."""

from html.parser import HTMLParser
import json
from pathlib import Path
import unittest

from capture_wazuh_ssh import parse_logtest_report
from compare_wazuh_ssh import ROOT, build_comparison, render_html


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.targets = set()

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if "id" in attributes:
            self.ids.add(attributes["id"])
        if attributes.get("href", "").startswith("#"):
            self.targets.add(attributes["href"][1:])


class WazuhSSHBaselineTests(unittest.TestCase):
    def test_logtest_parser_rejects_lost_or_changed_source_lines(self):
        report = (
            "Starting wazuh-logtest v4.14.11\n"
            "**Phase 1: Completed pre-decoding.\n\tfull event: 'line one'\n"
            "**Phase 2: Completed decoding.\n\tname: 'sshd'\n"
            "**Phase 3: Completed filtering (rules).\n\tid: '5760'\n"
            "\tlevel: '5'\n\tdescription: 'sshd: authentication failed.'\n"
            "**Alert to be generated.\n"
            "**Phase 1: Completed pre-decoding.\n\tfull event: 'line two'\n"
            "**Phase 2: Completed decoding.\n\tname: 'sshd'\n"
            "**Phase 3: Completed filtering (rules).\n\tid: '5715'\n"
            "\tlevel: '3'\n\tdescription: 'sshd: authentication success.'\n"
            "**Alert to be generated.\n"
        )
        version, records = parse_logtest_report(report, ["line one", "line two"], "SRC-TEST")
        self.assertEqual("4.14.11", version)
        self.assertEqual(["SRC-TEST#L1", "SRC-TEST#L2"], [row["raw_ref"] for row in records])
        with self.assertRaisesRegex(ValueError, "source line mismatch"):
            parse_logtest_report(report, ["line one", "different"], "SRC-TEST")
        with self.assertRaisesRegex(ValueError, "returned 2 blocks for 1 lines"):
            parse_logtest_report(report, ["line one"], "SRC-TEST")

    def test_committed_comparison_preserves_line_evidence_and_label_boundary(self):
        snapshot = json.loads((ROOT / "demo/wazuh_ssh_baseline/logtest_snapshot.json").read_text(encoding="utf-8"))
        self.assertEqual(15, len(snapshot["observations"]))
        self.assertNotIn("initial_label", json.dumps(snapshot))
        self.assertNotIn("reviewed_label", json.dumps(snapshot))
        self.assertNotIn("synthetic_benign_three_typos", json.dumps(snapshot))
        self.assertNotIn("lab_ssh_attack_two_2026-11-22", json.dumps(snapshot))
        comparison = build_comparison(ROOT)
        self.assertEqual(15, len(comparison["episodes"]))
        self.assertEqual(3, sum(row["python_error"] == "false_alarm" for row in comparison["episodes"]))
        self.assertEqual(3, sum(row["python_error"] == "miss" for row in comparison["episodes"]))
        self.assertEqual(116, sum(row["wazuh_alert_count"] for row in comparison["episodes"]))
        self.assertEqual(0, sum(len(row["wazuh_brute_force_rule_refs"]) for row in comparison["episodes"]))
        self.assertEqual(0, sum(row["split"] == "held_out_test" for row in comparison["episodes"]))
        page = render_html(comparison)
        links = Links()
        links.feed(page)
        self.assertLessEqual(links.targets, links.ids)
        self.assertIn("not an episode-level attack decision", page)
        for row in comparison["episodes"]:
            for record in row["wazuh_records"]:
                number = int(record["raw_ref"].rsplit("#L", 1)[1])
                self.assertIn(f'event-{row["observation_id"]}-{number}', links.ids)


if __name__ == "__main__":
    unittest.main()

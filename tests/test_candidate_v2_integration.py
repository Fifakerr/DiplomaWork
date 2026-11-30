"""Check the post-test candidate without opening the held-out groups again."""

import unittest
from html.parser import HTMLParser

from ssh_ordered_candidate import ROOT, build_candidate
from unified_candidate_view import build_candidate_view, render_html


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = set()
        self.hrefs = set()

    def handle_starttag(self, tag, attrs):
        data = dict(attrs)
        if "id" in data:
            self.ids.add(data["id"])
        if tag == "a" and data.get("href", "").startswith("#"):
            self.hrefs.add(data["href"][1:])


class CandidateV2IntegrationTests(unittest.TestCase):
    def test_candidate_uses_only_original_development_and_validation(self):
        result = build_candidate(ROOT)
        self.assertEqual(9, len(result["model"]["training_episode_ids"]))
        self.assertEqual(15, len(result["findings"]["observations"]))
        self.assertEqual(11, result["evaluation"]["development_count"])
        self.assertEqual(4, result["evaluation"]["validation_count"])
        self.assertEqual(0, result["evaluation"]["held_out_count"])
        self.assertNotIn("label", str(result["findings"]))
        self.assertTrue(all(not row["episode_id"].startswith(("H01", "H02"))
                            for row in result["evaluation"]["episodes"]))

    def test_common_view_preserves_sources_and_exposes_missing_context(self):
        rows = build_candidate_view(ROOT)
        page = render_html(rows)
        self.assertEqual(29, len(rows))
        ssh = [row for row in rows if row["case_type"] == "authentication"]
        network = [row for row in rows if row["case_type"] == "network"]
        self.assertEqual(15, len(ssh))
        self.assertEqual(14, len(network))
        self.assertTrue(all(row["candidate_v2"] is not None for row in ssh))
        self.assertTrue(all(row["network_context"]["context_status"] ==
                            "context_unavailable" for row in network))
        self.assertTrue(all(row["candidate_v2"]["rule_result"]["status"] ==
                            row["rule_result"]["status"] for row in ssh))
        for forbidden in ("simulated_attack", "benign_unusual", "scenario_label",
                          "tests/fixtures/", "H02-D", "NH01-E"):
            self.assertNotIn(forbidden, page)
        links = Links()
        links.feed(page)
        self.assertLessEqual(links.hrefs, links.ids)
        self.assertIn("context_unavailable", page)
        self.assertIn("same-source-line-order-v2", page)


if __name__ == "__main__":
    unittest.main()

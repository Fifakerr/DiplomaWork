"""Planning checks for the predeclared network held-out capture."""

import copy
import json
import subprocess
import sys
import unittest
from pathlib import Path

from capture_network_holdout import validate_plan


ROOT = Path(__file__).resolve().parents[1]
PLAN = ROOT / "plans/network-holdout-20261130-run01.json"


class NetworkHoldoutPlanningTests(unittest.TestCase):
    def test_committed_plans_have_five_disjoint_episodes_each(self):
        ids = set()
        for run in (1, 2):
            plan = json.loads((ROOT / f"plans/network-holdout-20261130-run{run:02}.json").read_text())
            self.assertEqual("20261130", validate_plan(plan))
            cases = {episode["case_id"] for episode in plan["episodes"]}
            self.assertFalse(ids & cases)
            ids |= cases
        self.assertEqual(10, len(ids))

    def test_rejects_overlapping_ports_and_changed_split(self):
        plan = json.loads(PLAN.read_text())
        overlap = copy.deepcopy(plan)
        overlap["episodes"][1]["start_port"] = overlap["episodes"][0]["start_port"]
        with self.assertRaisesRegex(ValueError, "overlap"):
            validate_plan(overlap)
        plan["split"] = "development"
        with self.assertRaisesRegex(ValueError, "split"):
            validate_plan(plan)

    def test_dry_run_needs_no_linux_capture_tools(self):
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / "capture_network_holdout.py"),
             "--plan", str(PLAN), "--dry-run"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("5 declared held-out episodes", result.stdout)


if __name__ == "__main__":
    unittest.main()

import subprocess
import sys
import unittest

from evaluate_rules import PROJECT_ROOT
from split_policy import capture_date_for_group, expected_split_for_group


class SplitPolicyTests(unittest.TestCase):
    def test_predeclared_hash_assigns_all_three_splits(self):
        self.assertEqual("development", expected_split_for_group("ssh-20261122-run01"))
        self.assertEqual("validation", expected_split_for_group("ssh-20261122-run03"))
        self.assertEqual("held_out_test", expected_split_for_group("ssh-20261122-run06"))

    def test_exposed_legacy_groups_remain_development(self):
        self.assertEqual("development", expected_split_for_group("kali-ssh-2026-11-17"))
        self.assertEqual(
            "development", expected_split_for_group("synthetic-counterexamples-2026-11-18")
        )

    def test_prospectively_declared_holdout_names(self):
        self.assertEqual("held_out_test", expected_split_for_group("ssh-holdout-20261130-run01"))
        self.assertEqual("20261130", capture_date_for_group("ssh-holdout-20261130-run02"))

    def test_invalid_group_names_are_rejected(self):
        for group_id in ("ssh-20260230-run01", "ssh-holdout-20260230-run01", "ssh-20261122-run1", "another-group", None):
            with self.subTest(group_id=group_id), self.assertRaises(ValueError):
                expected_split_for_group(group_id)

    def test_cli_reports_split_without_changing_register(self):
        result = subprocess.run(
            [sys.executable, "-B", str(PROJECT_ROOT / "split_policy.py"), "ssh-20261122-run03"],
            cwd=PROJECT_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual("ssh-20261122-run03\tvalidation", result.stdout.strip())


if __name__ == "__main__":
    unittest.main()

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from capture_ssh_lab import sanitize_log, validate_plan


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def sample_plan():
    return {
        "schema_version": 1,
        "group_id": "ssh-20261122-run04",
        "split": "development",
        "prepared_at_utc": "2026-11-22T12:00:00Z",
        "host_alias": "lab-host-04",
        "episodes": [
            {
                "episode_id": "example_authorised",
                "user": "kali",
                "user_alias": "labuser",
                "wrong_passwords": 1,
                "label": "benign",
                "action_note": "Authorised laboratory user",
            }
        ],
    }


class CapturePlanningTests(unittest.TestCase):
    def test_plan_cannot_move_a_group_to_another_split(self):
        plan = sample_plan()
        plan["split"] = "held_out_test"
        with self.assertRaisesRegex(ValueError, "must be assigned to development"):
            validate_plan(plan)

    def test_plan_rejects_password_field_before_it_can_be_committed(self):
        plan = sample_plan()
        plan["episodes"][0]["password"] = "should never be in a plan"
        with self.assertRaisesRegex(ValueError, "unsupported fields"):
            validate_plan(plan)

    def test_sanitisation_preserves_lines_and_exact_reverse_map(self):
        raw = (
            b"Nov 22 10:00:00 10 sshd[4]: Failed password for kali from 127.0.0.1 port 500 ssh2\n"
            b"Nov 22 10:00:01 10 sshd[5]: Accepted password for kali from 127.0.0.1 port 501 ssh2\n"
        )
        clean = sanitize_log(raw, host="10", host_alias="lab-host-04", user="kali", user_alias="labuser")
        self.assertEqual(2, len(clean.splitlines()))
        self.assertNotIn(b"kali", clean)
        self.assertEqual(raw, clean.replace(b"labuser", b"kali").replace(b" lab-host-04 ", b" 10 "))

    def test_dry_run_does_not_create_capture_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            plan_path = root / "plan.json"
            output_dir = root / "capture"
            plan_path.write_text(json.dumps(sample_plan()), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-B", str(PROJECT_ROOT / "capture_ssh_lab.py"),
                 "--plan", str(plan_path), "--output-dir", str(output_dir), "--dry-run"],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(0, result.returncode, result.stderr)
            self.assertIn("Dry run: no SSH connection", result.stdout)
            self.assertFalse(output_dir.exists())


if __name__ == "__main__":
    unittest.main()

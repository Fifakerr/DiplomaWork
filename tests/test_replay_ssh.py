import json
import subprocess
import sys
import unittest
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]


def replay(name, *, utc_offset="+00:00"):
    source = f"tests/fixtures/{name}.log"
    result = subprocess.run(
        [
            sys.executable,
            "-B",
            "replay_ssh.py",
            source,
            "--year",
            "2026",
            f"--utc-offset={utc_offset}",
        ],
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    return source, result


class ReplaySshTests(unittest.TestCase):
    def test_single_failure_has_no_finding(self):
        source, result = replay("single_failure_then_success")

        self.assertEqual(0, result.returncode, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(source, output["source"])
        self.assertEqual(2, output["event_count"])
        self.assertEqual([], output["skipped_raw_refs"])
        self.assertEqual(0, output["finding_count"])
        self.assertEqual([], output["findings"])

    def test_burst_has_one_finding_with_resolvable_lines(self):
        source, result = replay("burst_then_success")

        self.assertEqual(0, result.returncode, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(7, output["event_count"])
        self.assertEqual(1, output["finding_count"])
        refs = output["findings"][0]["evidence_event_ids"]
        self.assertEqual(
            [f"{source}#L2", f"{source}#L3", f"{source}#L6", f"{source}#L7"],
            refs,
        )
        for ref in refs:
            path, line_number = ref.rsplit("#L", 1)
            lines = (PROJECT_ROOT / path).read_text(encoding="utf-8").splitlines()
            self.assertTrue(lines[int(line_number) - 1].startswith("Nov 17 "))

    def test_unusual_benign_episode_and_skipped_line(self):
        source, result = replay("two_failures_then_success")

        self.assertEqual(0, result.returncode, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(4, output["line_count"])
        self.assertEqual(3, output["event_count"])
        self.assertEqual([f"{source}#L4"], output["skipped_raw_refs"])
        self.assertEqual(0, output["finding_count"])
        self.assertEqual([], output["findings"])

    def test_lab_journal_counts_only_sshd_password_messages(self):
        source, result = replay("lab_ssh_2026-11-17", utc_offset="-05:00")

        self.assertEqual(0, result.returncode, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(10, output["line_count"])
        self.assertEqual(4, output["event_count"])
        self.assertEqual(
            [f"{source}#L{number}" for number in (1, 3, 5, 7, 8, 10)],
            output["skipped_raw_refs"],
        )
        self.assertEqual(1, output["finding_count"])
        self.assertEqual(
            [f"{source}#L{number}" for number in (2, 4, 6, 9)],
            output["findings"][0]["evidence_event_ids"],
        )
        self.assertEqual("labuser", output["findings"][0]["user"])
        self.assertEqual("lab-host-01", output["findings"][0]["host"])

    def test_lab_single_failure_then_success_has_no_finding(self):
        source, result = replay("lab_ssh_one_failure_2026-11-17", utc_offset="-05:00")

        self.assertEqual(0, result.returncode, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(5, output["line_count"])
        self.assertEqual(2, output["event_count"])
        self.assertEqual(
            [f"{source}#L1", f"{source}#L3", f"{source}#L5"],
            output["skipped_raw_refs"],
        )
        self.assertEqual(0, output["finding_count"])
        self.assertEqual([], output["findings"])

    def test_lab_two_failures_then_success_has_no_finding(self):
        source, result = replay("lab_ssh_two_failures_2026-11-17", utc_offset="-05:00")

        self.assertEqual(0, result.returncode, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(8, output["line_count"])
        self.assertEqual(3, output["event_count"])
        self.assertEqual(
            [f"{source}#L{number}" for number in (1, 3, 4, 6, 8)],
            output["skipped_raw_refs"],
        )
        self.assertEqual(0, output["finding_count"])
        self.assertEqual([], output["findings"])

    def test_invalid_offset_is_rejected(self):
        _, result = replay("single_failure_then_success", utc_offset="not-an-offset")

        self.assertEqual(2, result.returncode)
        self.assertEqual("", result.stdout)
        self.assertIn("utc_offset must have the form", result.stderr)


if __name__ == "__main__":
    unittest.main()

import unittest
from pathlib import Path

from ssh_parser import parse_sshd_lines
from ssh_rule import RULE_ID, detect_ssh_bursts


FIXTURE_DIR = Path(__file__).parent / "fixtures"


def parse_fixture(name):
    source = f"tests/fixtures/{name}.log"
    lines = (FIXTURE_DIR / f"{name}.log").read_text(encoding="utf-8").splitlines()
    events, skipped = parse_sshd_lines(
        lines, source=source, year=2026, utc_offset="+00:00"
    )
    return source, lines, events, skipped


class SshParserTests(unittest.TestCase):
    def test_single_failure_then_success_stays_benign(self):
        source, lines, events, skipped = parse_fixture("single_failure_then_success")

        self.assertEqual(2, len(lines))
        self.assertEqual([], skipped)
        self.assertEqual([f"{source}#L1", f"{source}#L2"],
                         [event["event_id"] for event in events])
        self.assertEqual([], detect_ssh_bursts(events))

    def test_burst_alerts_with_resolvable_raw_line_references(self):
        source, lines, events, skipped = parse_fixture("burst_then_success")
        findings = detect_ssh_bursts(events)

        self.assertEqual([], skipped)
        self.assertEqual(1, len(findings))
        self.assertEqual(RULE_ID, findings[0]["rule_id"])
        self.assertEqual("alice", findings[0]["user"])
        self.assertEqual("linux-01", findings[0]["host"])
        self.assertEqual(f"{source}#L7", findings[0]["success_event_id"])
        self.assertEqual(
            [f"{source}#L2", f"{source}#L3", f"{source}#L6", f"{source}#L7"],
            findings[0]["evidence_event_ids"],
        )
        events_by_id = {event["event_id"]: event for event in events}
        for ref in findings[0]["evidence_event_ids"]:
            self.assertEqual(ref, events_by_id[ref]["raw_ref"])
            self.assertEqual(source, ref.rsplit("#L", 1)[0])
            line_number = int(ref.rsplit("#L", 1)[1])
            self.assertTrue(lines[line_number - 1].startswith("Nov 17 "))

    def test_unrecognized_or_incomplete_lines_are_reported(self):
        source = "tests/fixtures/incomplete.log"
        lines = [
            "Nov 17 12:00:00 linux-01 sshd[1201]: Failed password for alice from 192.0.2.10 port 41001 ssh2",
            "Nov 17 12:00:01 linux-01 sshd[1201]: Failed password for from 192.0.2.10 port 41002 ssh2",
            "Nov 17 12:00:02 linux-01 sshd[1201]: Connection closed by 192.0.2.10",
        ]
        events, skipped = parse_sshd_lines(
            lines, source=source, year=2026, utc_offset="+00:00"
        )

        self.assertEqual([f"{source}#L1"], [event["event_id"] for event in events])
        self.assertEqual([f"{source}#L2", f"{source}#L3"], skipped)
        self.assertEqual("alice", events[0]["user"])

    def test_supplied_offset_is_converted_to_utc(self):
        source = "tests/fixtures/offset.log"
        lines = [
            "Nov 17 18:00:00 linux-01 sshd[1201]: Failed password for alice from 192.0.2.10 port 41001 ssh2"
        ]
        events, skipped = parse_sshd_lines(
            lines, source=source, year=2026, utc_offset="+06:00"
        )

        self.assertEqual([], skipped)
        self.assertEqual("2026-11-17T12:00:00Z", events[0]["event_time"])

    def test_lab_journal_uses_recorded_offset(self):
        source = "tests/fixtures/lab_ssh_2026-11-17.log"
        lines = (FIXTURE_DIR / "lab_ssh_2026-11-17.log").read_text(
            encoding="utf-8"
        ).splitlines()
        events, skipped = parse_sshd_lines(
            lines, source=source, year=2026, utc_offset="-05:00"
        )

        self.assertEqual(6, len(skipped))
        self.assertEqual("2026-11-17T18:07:10Z", events[0]["event_time"])
        self.assertEqual("2026-11-17T18:07:39Z", events[-1]["event_time"])

    def test_separated_benign_lab_episodes_do_not_accumulate_failures(self):
        events = []
        for name in ("lab_ssh_one_failure_2026-11-17", "lab_ssh_two_failures_2026-11-17"):
            source = f"tests/fixtures/{name}.log"
            lines = (FIXTURE_DIR / f"{name}.log").read_text(
                encoding="utf-8"
            ).splitlines()
            parsed, _ = parse_sshd_lines(
                lines, source=source, year=2026, utc_offset="-05:00"
            )
            events.extend(parsed)

        self.assertEqual(5, len(events))
        self.assertEqual([], detect_ssh_bursts(events))

    def test_full_lab_timeline_has_only_the_burst_finding(self):
        events = []
        for name in (
            "lab_ssh_2026-11-17",
            "lab_ssh_one_failure_2026-11-17",
            "lab_ssh_two_failures_2026-11-17",
        ):
            source = f"tests/fixtures/{name}.log"
            lines = (FIXTURE_DIR / f"{name}.log").read_text(
                encoding="utf-8"
            ).splitlines()
            parsed, _ = parse_sshd_lines(
                lines, source=source, year=2026, utc_offset="-05:00"
            )
            events.extend(parsed)

        findings = detect_ssh_bursts(events)
        self.assertEqual(9, len(events))
        self.assertEqual(1, len(findings))
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_2026-11-17.log#L{number}" for number in (2, 4, 6, 9)],
            findings[0]["evidence_event_ids"],
        )

    def test_run01_separated_episodes_have_only_the_first_finding(self):
        events = []
        for name in ("lab_ssh_benign_three_2026-11-22", "lab_ssh_attack_two_2026-11-22"):
            source = f"tests/fixtures/{name}.log"
            lines = (FIXTURE_DIR / f"{name}.log").read_text(encoding="utf-8").splitlines()
            parsed, _ = parse_sshd_lines(
                lines, source=source, year=2026, utc_offset="-05:00"
            )
            events.extend(parsed)

        findings = detect_ssh_bursts(events)
        self.assertEqual(7, len(events))
        self.assertEqual(1, len(findings))
        self.assertEqual(
            [f"tests/fixtures/lab_ssh_benign_three_2026-11-22.log#L{number}" for number in (5, 6, 8, 11)],
            findings[0]["evidence_event_ids"],
        )


if __name__ == "__main__":
    unittest.main()

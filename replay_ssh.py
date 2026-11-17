"""Replay one small SSH log file through the parser and rule, offline."""

import argparse
import json
from pathlib import Path

from ssh_parser import parse_sshd_lines
from ssh_rule import detect_ssh_bursts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log_file", type=Path, help="input sshd log file")
    parser.add_argument("--year", type=int, required=True, help="year absent from syslog lines")
    parser.add_argument(
        "--utc-offset", required=True, help="source timezone offset, such as +00:00"
    )
    args = parser.parse_args(argv)

    source = args.log_file.as_posix()
    try:
        lines = args.log_file.read_text(encoding="utf-8").splitlines()
        events, skipped_raw_refs = parse_sshd_lines(
            lines, source=source, year=args.year, utc_offset=args.utc_offset
        )
        findings = detect_ssh_bursts(events)
    except (OSError, UnicodeError, ValueError) as exc:
        parser.error(str(exc))

    print(
        json.dumps(
            {
                "source": source,
                "line_count": len(lines),
                "event_count": len(events),
                "skipped_raw_refs": skipped_raw_refs,
                "finding_count": len(findings),
                "findings": findings,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

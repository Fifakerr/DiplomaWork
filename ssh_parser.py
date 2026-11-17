"""Normalize a small, explicit subset of Linux SSH authentication log lines."""

import re
from datetime import datetime, timezone


_HEADER = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<clock>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"sshd(?:-session)?\[\d+\]:\s+(?P<message>.+)$"
)
_FAILED = re.compile(
    r"^Failed password for (?:invalid user )?(?P<user>\S+) "
    r"from \S+ port \d+ ssh2$"
)
_ACCEPTED = re.compile(
    r"^Accepted password for (?P<user>\S+) from \S+ port \d+ ssh2$"
)


def parse_sshd_lines(lines, *, source, year, utc_offset):
    """Return (events, skipped_raw_refs) from numbered lines in one source.

    ``year`` and ``utc_offset`` are required because syslog timestamps omit
    them. Event IDs double as references to the original source line.
    Unrecognized or incomplete lines are reported as skipped, never guessed.
    """
    if not source:
        raise ValueError("source must identify the input file")
    if isinstance(year, bool) or not isinstance(year, int) or not 1 <= year <= 9999:
        raise ValueError("year must be an integer from 1 to 9999")
    if not isinstance(utc_offset, str) or not re.fullmatch(r"[+-]\d{2}:\d{2}", utc_offset):
        raise ValueError("utc_offset must have the form +HH:MM or -HH:MM")
    try:
        datetime.strptime(f"2000 Jan 01 00:00:00 {utc_offset}", "%Y %b %d %H:%M:%S %z")
    except ValueError as exc:
        raise ValueError("utc_offset must be a valid UTC offset") from exc

    events = []
    skipped_raw_refs = []

    for line_number, line in enumerate(lines, start=1):
        raw_ref = f"{source}#L{line_number}"
        header = _HEADER.fullmatch(line.rstrip("\r\n"))
        if header is None:
            skipped_raw_refs.append(raw_ref)
            continue

        message = header["message"]
        failed = _FAILED.fullmatch(message)
        accepted = _ACCEPTED.fullmatch(message)
        if failed is None and accepted is None:
            skipped_raw_refs.append(raw_ref)
            continue

        local_time = datetime.strptime(
            f"{year} {header['month']} {header['day']} "
            f"{header['clock']} {utc_offset}",
            "%Y %b %d %H:%M:%S %z",
        )
        event_time = (
            local_time.astimezone(timezone.utc)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z")
        )
        events.append(
            {
                "event_id": raw_ref,
                "raw_ref": raw_ref,
                "event_time": event_time,
                "host": header["host"],
                "user": (failed or accepted)["user"],
                "event_type": "password_failure" if failed else "login_success",
            }
        )

    return events, skipped_raw_refs

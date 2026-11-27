"""Deterministic, label-free SSH episode features for the first ML candidate."""

import hashlib
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ssh_parser import parse_sshd_lines


FEATURE_WINDOW = timedelta(seconds=300)
FEATURE_NAMES = (
    "failure_count_5m",
    "failure_span_seconds",
    "last_failure_gap_seconds",
    "distinct_connection_count_5m",
)
_PORT = re.compile(r"\bport (?P<port>\d+) ssh2$")


def _time(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None:
        raise ValueError("SSH event and episode times must include a UTC offset")
    return parsed.astimezone(timezone.utc)


def _iso(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def _source_path(root, source):
    if not isinstance(source, str) or not source or Path(source).is_absolute():
        raise ValueError("source must be a relative repository path")
    base = Path(root).resolve()
    path = (base / source).resolve()
    try:
        path.relative_to(base)
    except ValueError as exc:
        raise ValueError("source escapes the repository") from exc
    return path


def load_episode_observation(episode, *, root):
    """Parse one complete source interval and derive features without labels."""
    source = episode["source"]
    path = _source_path(root, source)
    raw = path.read_bytes()
    lines = raw.decode("utf-8").splitlines()
    events, skipped = parse_sshd_lines(
        lines, source=source, year=episode["year"],
        utc_offset=episode["utc_offset"],
    )
    if len(events) + len(skipped) != len(lines):
        raise ValueError(f"unaccounted source lines: {source}")
    start, end = _time(episode["start_utc"]), _time(episode["end_utc"])
    if end < start:
        raise ValueError(f"reversed episode bounds: {source}")
    if any(not start <= _time(event["event_time"]) <= end for event in events):
        raise ValueError(f"parsed event outside episode bounds: {source}")
    successes = [event for event in events if event["event_type"] == "login_success"]
    if len(successes) != 1:
        raise ValueError(f"first prototype requires one SSH login success: {source}")
    success = successes[0]
    if any((event["host"], event["user"]) != (success["host"], success["user"])
           for event in events):
        raise ValueError(f"first prototype requires one host and user: {source}")
    success_time = _time(success["event_time"])
    window_start = success_time - FEATURE_WINDOW
    failures = sorted(
        (event for event in events
         if event["event_type"] == "password_failure"
         and window_start <= _time(event["event_time"]) < success_time),
        key=lambda event: (_time(event["event_time"]), event["event_id"]),
    )
    failure_times = [_time(event["event_time"]) for event in failures]
    selected = [*failures, success]
    ports = set()
    for event in selected:
        line_number = int(event["raw_ref"].rsplit("#L", 1)[1])
        match = _PORT.search(lines[line_number - 1])
        if match is None:
            raise ValueError(f"parsed event lacks source port: {event['raw_ref']}")
        ports.add(int(match["port"]))
    features = {
        "failure_count_5m": len(failures),
        "failure_span_seconds": (
            (failure_times[-1] - failure_times[0]).total_seconds()
            if len(failure_times) >= 2 else 0.0
        ),
        "last_failure_gap_seconds": (
            (success_time - failure_times[-1]).total_seconds()
            if failure_times else 0.0
        ),
        "distinct_connection_count_5m": len(ports),
    }
    return {
        "episode_id": episode["episode_id"],
        "source": source,
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_line_count": len(lines),
        "capture_start_utc": _iso(start),
        "capture_end_utc": _iso(end),
        "feature_window_start_utc": _iso(window_start),
        "feature_window_end_utc": _iso(success_time),
        "observed_history_start_utc": _iso(max(start, window_start)),
        "host": success["host"],
        "user": success["user"],
        "events": events,
        "skipped_raw_refs": skipped,
        "feature_values": features,
        "feature_evidence_ids": [event["event_id"] for event in selected],
        "source_lines": lines,
    }

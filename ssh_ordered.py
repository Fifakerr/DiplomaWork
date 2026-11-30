"""Candidate-v2 SSH rule: resolve same-second ties by source-line order."""

import re
from datetime import datetime, timedelta


FAILURE_THRESHOLD = 3
WINDOW = timedelta(minutes=5)
RULE_ID = "ssh_password_failures_then_success_ordered_v2"
ORDERING_POLICY_VERSION = "same-source-line-order-v2"
_REF = re.compile(r"^(?P<source>.+)#L(?P<line>[1-9][0-9]*)$")


def event_time(event):
    value = datetime.fromisoformat(event["event_time"].replace("Z", "+00:00"))
    if value.tzinfo is None:
        raise ValueError("SSH event_time must include a timezone")
    return value


def source_position(event):
    raw_ref = event.get("raw_ref")
    match = _REF.fullmatch(raw_ref) if isinstance(raw_ref, str) else None
    if match is None:
        return None
    return match["source"], int(match["line"])


def precedes_failure(failure, success):
    """Accept equal-second order only when one source proves line order."""
    failure_time, success_time = event_time(failure), event_time(success)
    if failure_time < success_time:
        return True
    if failure_time > success_time:
        return False
    left, right = source_position(failure), source_position(success)
    return left is not None and right is not None and left[0] == right[0] and left[1] < right[1]


def preceding_failures(events, success):
    success_time = event_time(success)
    start = success_time - WINDOW
    selected = [
        event for event in events
        if event["event_type"] == "password_failure"
        and event["user"] == success["user"]
        and event["host"] == success["host"]
        and start <= event_time(event)
        and precedes_failure(event, success)
    ]
    return sorted(selected, key=lambda event: (
        event_time(event), source_position(event) or ("", 0), event["event_id"]
    ))


def detect_ssh_bursts(events):
    findings = []
    for success in sorted(events, key=event_time):
        if success["event_type"] != "login_success":
            continue
        failures = preceding_failures(events, success)
        if len(failures) >= FAILURE_THRESHOLD:
            findings.append({
                "rule_id": RULE_ID,
                "user": success["user"], "host": success["host"],
                "success_event_id": success["event_id"],
                "evidence_event_ids": [
                    *(event["event_id"] for event in failures),
                    success["event_id"],
                ],
            })
    return findings

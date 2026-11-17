"""Rules-only detection for normalized Linux SSH authentication events."""

from datetime import datetime, timedelta


FAILURE_THRESHOLD = 3
WINDOW = timedelta(minutes=5)
RULE_ID = "ssh_password_failures_then_success"


def _event_time(event):
    timestamp = datetime.fromisoformat(event["event_time"].replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("event_time must include a timezone")
    return timestamp


def detect_ssh_bursts(events):
    """Return one finding per success with enough preceding matching failures.

    Each evidence ID refers to an original event in ``events``. Failures at the
    exact start of the five-minute window count; failures at or after the
    success do not.
    """
    ordered_events = sorted(events, key=_event_time)
    findings = []

    for success in ordered_events:
        if success["event_type"] != "login_success":
            continue

        success_time = _event_time(success)
        matching_failures = [
            event
            for event in ordered_events
            if event["event_type"] == "password_failure"
            and event["user"] == success["user"]
            and event["host"] == success["host"]
            and success_time - WINDOW <= _event_time(event) < success_time
        ]
        if len(matching_failures) < FAILURE_THRESHOLD:
            continue

        findings.append(
            {
                "rule_id": RULE_ID,
                "user": success["user"],
                "host": success["host"],
                "success_event_id": success["event_id"],
                "evidence_event_ids": [
                    *(event["event_id"] for event in matching_failures),
                    success["event_id"],
                ],
            }
        )

    return findings

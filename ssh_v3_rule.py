"""Prospective v3 SSH behavior rule: two ordered failures then success."""

from ssh_ordered import event_time, preceding_failures


FAILURE_THRESHOLD = 2
WINDOW_SECONDS = 300
RULE_ID = "ssh_two_password_failures_then_success_ordered_v3"


def detect_ssh_bursts(events):
    """Return behavior matches with source-event IDs; infer no authorisation."""
    findings = []
    for success in sorted(events, key=event_time):
        if success["event_type"] != "login_success":
            continue
        failures = preceding_failures(events, success)
        if len(failures) >= FAILURE_THRESHOLD:
            findings.append({
                "rule_id": RULE_ID,
                "user": success["user"],
                "host": success["host"],
                "success_event_id": success["event_id"],
                "evidence_event_ids": [
                    *(event["event_id"] for event in failures),
                    success["event_id"],
                ],
            })
    return findings

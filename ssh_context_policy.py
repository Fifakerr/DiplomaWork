"""Candidate v3 SSH review context from narrowly scoped, prior records.

This annotates an existing detector finding. It does not infer authorisation
from sshd text, change rule/ML/OR outputs, or authenticate the record issuer.
Callers must supply verified source lines keyed by each event's raw_ref.
"""

import re
from datetime import timedelta
from ipaddress import ip_address

from prototype_contracts import (utc_time, validate_detector_result,
                                 validate_fusion_result)
from ssh_ordered import precedes_failure


POLICY_VERSION = "ssh-context-v0"
ACTIVITY_SCOPE = "controlled_password_retry_exercise"
MAX_RECORD_DURATION = timedelta(minutes=15)
RECORD_FIELDS = {
    "schema_version", "context_id", "source_ref", "approved_by",
    "recorded_at_utc", "valid_from_utc", "valid_until_utc",
    "activity_scope", "host", "user", "origin_ip",
    "max_password_failures",
}
_SOURCE_LINE = re.compile(
    r"^[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+"
    r"(?P<host>\S+)\s+sshd(?:-session)?\[\d+\]:\s+"
    r"(?P<action>Failed|Accepted) password for "
    r"(?P<invalid>invalid user )?(?P<user>\S+) from (?P<origin>\S+) "
    r"port \d+ ssh2$"
)


def validate_record(record):
    """Reject broad or retrospective records before matching any activity."""
    if not isinstance(record, dict) or set(record) != RECORD_FIELDS:
        raise ValueError("SSH context record fields are incomplete")
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValueError("unsupported SSH context record")
    if not all(isinstance(record[key], str) and record[key].strip()
               for key in ("context_id", "source_ref", "approved_by",
                           "activity_scope", "host", "user", "origin_ip")):
        raise ValueError("SSH context provenance or scope is incomplete")
    if record["activity_scope"] != ACTIVITY_SCOPE:
        raise ValueError("SSH context needs a specific retry-exercise scope")
    ip_address(record["origin_ip"])
    if (type(record["max_password_failures"]) is not int
            or not 0 <= record["max_password_failures"] <= 10):
        raise ValueError("invalid SSH context failure bound")
    recorded = utc_time(record["recorded_at_utc"])
    start = utc_time(record["valid_from_utc"])
    end = utc_time(record["valid_until_utc"])
    if not recorded <= start < end or end - start > MAX_RECORD_DURATION:
        raise ValueError("SSH context must precede a narrow validity window")
    return start, end


def _source_origin(event, raw_lines):
    ref = event["raw_ref"]
    raw = raw_lines.get(ref)
    match = _SOURCE_LINE.fullmatch(raw.rstrip("\r\n")) if isinstance(raw, str) else None
    if match is None:
        raise ValueError(f"SSH context source line cannot be verified: {ref}")
    kind = "password_failure" if match["action"] == "Failed" else "login_success"
    if (event["event_type"] != kind or event["host"] != match["host"]
            or event["user"] != match["user"]):
        raise ValueError(f"SSH context event differs from source line: {ref}")
    origin = ip_address(match["origin"])
    return origin, match["invalid"] is not None


def _matches(record, bounds, events, origins, invalid_users):
    start, end = bounds
    if any(invalid_users):
        return False
    if any(event["host"] != record["host"] or event["user"] != record["user"]
           or origin != ip_address(record["origin_ip"])
           or not start <= utc_time(event["event_time"]) < end
           for event, origin in zip(events, origins)):
        return False
    failures = [event for event in events if event["event_type"] == "password_failure"]
    successes = [event for event in events if event["event_type"] == "login_success"]
    return (len(successes) == 1
            and len(failures) <= record["max_password_failures"]
            and all(precedes_failure(failure, successes[0]) for failure in failures))


def apply_ssh_context(observation_id, events, raw_lines, rule_result,
                      ml_result, hybrid_result, records=()):
    """Add review guidance while preserving the existing detector finding."""
    if not isinstance(events, list) or not events:
        raise ValueError("SSH context requires source events")
    if not isinstance(raw_lines, dict) or not isinstance(records, (list, tuple)):
        raise ValueError("SSH context needs source lines and record sequence")
    event_ids = []
    origins, invalid_users = [], []
    for event in events:
        required = {"event_id", "raw_ref", "event_time", "host", "user", "event_type"}
        if not isinstance(event, dict) or not required <= set(event):
            raise ValueError("SSH context event fields are incomplete")
        if (event["event_id"] != event["raw_ref"]
                or event["event_type"] not in {"password_failure", "login_success"}):
            raise ValueError("SSH context event identity or type is invalid")
        utc_time(event["event_time"])
        origin, invalid = _source_origin(event, raw_lines)
        event_ids.append(event["event_id"])
        origins.append(origin)
        invalid_users.append(invalid)
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("SSH context contains duplicate source events")
    validate_detector_result(rule_result, observation_id=observation_id,
                             event_ids=event_ids)
    validate_detector_result(ml_result, observation_id=observation_id,
                             event_ids=event_ids)
    validate_fusion_result(hybrid_result, observation_id=observation_id,
                           event_ids=event_ids)
    if (hybrid_result["rule_result_id"] != rule_result["result_id"]
            or hybrid_result["ml_result_id"] != ml_result["result_id"]):
        raise ValueError("SSH context detector references differ")

    matches = []
    for record in records:
        bounds = validate_record(record)
        if _matches(record, bounds, events, origins, invalid_users):
            matches.append(record)
    if len(matches) > 1:
        context_status, context_ref = "context_ambiguous", None
    elif matches:
        context_status, context_ref = "approved_matching", matches[0]["source_ref"]
    elif records:
        context_status, context_ref = "context_mismatch", None
    else:
        context_status, context_ref = "context_unavailable", None

    detector_unavailable = (rule_result["status"] == "unavailable"
                            or ml_result["status"] == "unavailable")
    if hybrid_result["status"] == "incomplete":
        status, priority = "incomplete", "unknown"
    elif hybrid_result["status"] == "no_finding":
        status, priority = "no_finding", "none"
    elif detector_unavailable:
        status, priority = "needs_review", hybrid_result["priority"]
    elif context_status == "approved_matching":
        status, priority = "expected_authorized_activity", "informational"
    else:
        status, priority = "needs_review", hybrid_result["priority"]
    return {
        "policy_version": POLICY_VERSION,
        "observation_id": observation_id,
        "rule_result_id": rule_result["result_id"],
        "ml_result_id": ml_result["result_id"],
        "hybrid_finding_id": hybrid_result["finding_id"],
        "underlying_finding_status": hybrid_result["status"],
        "underlying_priority": hybrid_result["priority"],
        "context_status": context_status,
        "context_ref": context_ref,
        "status": status,
        "priority": priority,
        "evidence_event_ids": list(hybrid_result["evidence_event_ids"]),
    }

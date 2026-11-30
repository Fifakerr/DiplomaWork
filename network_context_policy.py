"""Explicit review policy for independently supplied network activity context.

An approval record is not derived from Zeek rows or scenario labels. This
policy preserves rule/ML outputs and never declares an attack from telemetry.
"""

from ipaddress import ip_address

from prototype_contracts import utc_time


POLICY_VERSION = "network-context-v0"
APPROVAL_FIELDS = {
    "schema_version", "context_id", "source_ref", "approved_by",
    "valid_from_utc", "valid_until_utc", "orig_ip", "resp_ip",
    "port_low", "port_high",
}


def validate_approval(record):
    if not isinstance(record, dict) or set(record) != APPROVAL_FIELDS:
        raise ValueError("approval record fields are incomplete")
    if type(record["schema_version"]) is not int or record["schema_version"] != 1:
        raise ValueError("unsupported approval record")
    if not all(isinstance(record[key], str) and record[key].strip()
               for key in ("context_id", "source_ref", "approved_by",
                           "orig_ip", "resp_ip")):
        raise ValueError("approval provenance or endpoints are incomplete")
    ip_address(record["orig_ip"])
    ip_address(record["resp_ip"])
    start, end = utc_time(record["valid_from_utc"]), utc_time(record["valid_until_utc"])
    if start >= end:
        raise ValueError("approval time interval is empty")
    for key in ("port_low", "port_high"):
        value = record[key]
        if type(value) is not int or not 1 <= value <= 65535:
            raise ValueError("approval port bounds are invalid")
    if record["port_low"] > record["port_high"]:
        raise ValueError("approval port range is reversed")
    return start, end


def apply_network_context(observation_id, events, rule_result, ml_result, approval=None):
    """Return review guidance without suppressing either detector result."""
    if (rule_result["observation_id"] != observation_id
            or ml_result["observation_id"] != observation_id):
        raise ValueError("detector result belongs to another observation")
    allowed = {"matched", "no_match", "unavailable"}
    if rule_result["status"] not in allowed or ml_result["status"] not in allowed:
        raise ValueError("unsupported detector status")
    if not events:
        raise ValueError("network context requires source events")
    matched = (rule_result["status"] == "matched"
               or ml_result["status"] == "matched")
    unavailable = (rule_result["status"] == "unavailable"
                   or ml_result["status"] == "unavailable")
    context_status = "context_unavailable"
    context_ref = None
    if approval is not None:
        start, end = validate_approval(approval)
        coverage = []
        for event in events:
            network = event["network"]
            port = network["resp_port"]
            coverage.append(
                start <= utc_time(event["event_time_utc"]) < end
                and network["orig_ip"] == approval["orig_ip"]
                and network["resp_ip"] == approval["resp_ip"]
                and type(port) is int
                and approval["port_low"] <= port <= approval["port_high"]
            )
        context_status = "approved_matching" if all(coverage) else "context_mismatch"
        if all(coverage):
            context_ref = approval["source_ref"]
    if unavailable:
        status, priority = "incomplete", "unknown"
    elif matched and context_status == "approved_matching":
        status, priority = "expected_authorized_activity", "informational"
    elif matched:
        status, priority = "needs_review", "medium"
    else:
        status, priority = "no_finding", "none"
    return {
        "policy_version": POLICY_VERSION,
        "observation_id": observation_id,
        "rule_result_id": rule_result["result_id"],
        "ml_result_id": ml_result["result_id"],
        "context_status": context_status,
        "context_ref": context_ref,
        "status": status,
        "priority": priority,
        "evidence_event_ids": list(dict.fromkeys([
            *(rule_result["evidence_event_ids"] if rule_result["status"] == "matched" else []),
            *(ml_result["evidence_event_ids"] if ml_result["status"] == "matched" else []),
        ])),
    }

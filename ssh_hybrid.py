"""Versioned Rules OR ML review policy for one SSH observation."""

from prototype_contracts import validate_detector_result, validate_fusion_result


POLICY_VERSION = "ssh-or-v1"


def fuse_ssh_results(observation_id, rule_result, ml_result, *, event_ids):
    """Preserve both detector outputs, including no-match and unavailable."""
    validate_detector_result(
        rule_result, observation_id=observation_id, event_ids=event_ids
    )
    validate_detector_result(
        ml_result, observation_id=observation_id, event_ids=event_ids
    )
    rule_match = rule_result["status"] == "matched"
    ml_match = ml_result["status"] == "matched"
    available = (
        rule_result["status"] != "unavailable"
        and ml_result["status"] != "unavailable"
    )
    disagreement = available and rule_match != ml_match
    if rule_match and ml_match:
        status, priority, reasons = "finding", "high", ["rule_and_ml_match"]
    elif rule_match:
        status, priority, reasons = "finding", "medium", ["rule_match"]
        reasons.append(
            "ml_unavailable" if ml_result["status"] == "unavailable"
            else "ml_no_match"
        )
    elif ml_match:
        status, priority, reasons = "finding", "medium", ["ml_match"]
        reasons.append(
            "rule_unavailable" if rule_result["status"] == "unavailable"
            else "rule_no_match"
        )
    elif not available:
        status, priority, reasons = "incomplete", "unknown", ["detector_unavailable"]
    else:
        status, priority, reasons = "no_finding", "none", ["neither_detector_matched"]
    evidence = list(dict.fromkeys([
        *(rule_result["evidence_event_ids"] if rule_match else []),
        *(ml_result["evidence_event_ids"] if ml_match else []),
    ]))
    result = {
        "finding_id": f"{observation_id}:{POLICY_VERSION}",
        "observation_id": observation_id,
        "policy_version": POLICY_VERSION,
        "status": status,
        "priority": priority,
        "rule_result_id": rule_result["result_id"],
        "ml_result_id": ml_result["result_id"],
        "disagreement": disagreement,
        "reason_codes": reasons,
        "evidence_event_ids": evidence,
    }
    validate_fusion_result(result, observation_id=observation_id, event_ids=event_ids)
    return result

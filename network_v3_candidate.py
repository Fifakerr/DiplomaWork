"""Compose frozen network rule, registered behavior model, and lab context."""

import hashlib
from pathlib import Path

from network_context_policy import apply_network_context, validate_approval
from network_features import extract_network_features
from network_rule import RULE_ID, detect_port_sweep
from network_v3_behavior import score_behavior_candidate
from prototype_contracts import validate_detector_result


ROOT = Path(__file__).resolve().parent


def build_v3_network_finding(observation_id, events, model, approvals=(),
                             *, window_start_utc, window_end_utc):
    """Score behavior before applying independently supplied schedule records."""
    if not isinstance(events, list) or not events:
        raise ValueError("network candidate needs source events")
    event_ids = [event["event_id"] for event in events]
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("duplicate network event ID")
    features = extract_network_features(events)
    finding = detect_port_sweep(events)
    rule = {
        "result_id": f"{observation_id}:network-rule", "observation_id": observation_id,
        "case_type": "network", "window_start_utc": window_start_utc,
        "window_end_utc": window_end_utc, "detector_id": RULE_ID,
        "detector_version": "sha256:" + hashlib.sha256((ROOT / "network_rule.py").read_bytes()).hexdigest(),
        "status": "matched" if finding else "no_match", "score_type": "boolean",
        "score": 1 if finding else 0,
        "evidence_event_ids": finding["evidence_event_ids"] if finding else [],
    }
    score = score_behavior_candidate(model, features)
    ml = {
        "result_id": f"{observation_id}:network-v3-ml", "observation_id": observation_id,
        "case_type": "network", "window_start_utc": window_start_utc,
        "window_end_utc": window_end_utc,
        "detector_id": "network_rejected_only_sweep_logistic_v3",
        "detector_version": model["model_id"],
        "status": "matched" if score >= model["match_threshold"] else "no_match",
        "score_type": "candidate_score", "score": score,
        "evidence_event_ids": event_ids,
    }
    validate_detector_result(rule, observation_id=observation_id, event_ids=event_ids, case_type="network")
    validate_detector_result(ml, observation_id=observation_id, event_ids=event_ids, case_type="network")
    attempted = []
    for approval in approvals:
        validate_approval(approval)
        attempted.append(apply_network_context(observation_id, events, rule, ml, approval))
    matches = [row for row in attempted if row["context_status"] == "approved_matching"]
    if len(matches) > 1:
        raise ValueError("multiple network approval records match one observation")
    context = (matches[0] if matches else attempted[0] if attempted
               else apply_network_context(observation_id, events, rule, ml))
    return {"features": features, "rule": rule, "ml": ml, "context": context}

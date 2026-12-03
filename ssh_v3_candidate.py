"""Compose the registered two-failure SSH rule with unchanged ML and context.

The caller supplies a verified source-line map and an already versioned ML
detector result. This module does not train a model or infer authorisation.
"""

import hashlib
from pathlib import Path

from prototype_contracts import validate_detector_result
from ssh_context_policy import apply_ssh_context
from ssh_hybrid import fuse_ssh_results
from ssh_v3_rule import RULE_ID, detect_ssh_bursts


ROOT = Path(__file__).resolve().parent


def rule_version():
    digest = hashlib.sha256()
    for name in ("ssh_v3_rule.py", "ssh_ordered.py"):
        digest.update(name.encode("ascii") + b"\0")
        digest.update((ROOT / name).read_bytes())
    return "sha256:" + digest.hexdigest()


def build_v3_ssh_finding(observation_id, events, raw_lines, ml_result,
                         *, window_start_utc, window_end_utc, context_records=()):
    """Return rule, existing ML, OR, and context triage as separate objects."""
    if not isinstance(events, list) or not events:
        raise ValueError("v3 SSH candidate needs one bounded event list")
    event_ids = [event["event_id"] for event in events]
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("duplicate v3 SSH event ID")
    findings = detect_ssh_bursts(events)
    if len(findings) > 1:
        raise ValueError("v3 SSH observation has multiple successes with findings")
    rule = {
        "result_id": f"{observation_id}:ssh-v3-rule",
        "observation_id": observation_id,
        "case_type": "authentication",
        "window_start_utc": window_start_utc,
        "window_end_utc": window_end_utc,
        "detector_id": RULE_ID,
        "detector_version": rule_version(),
        "status": "matched" if findings else "no_match",
        "score_type": "boolean",
        "score": 1 if findings else 0,
        "evidence_event_ids": findings[0]["evidence_event_ids"] if findings else [],
    }
    validate_detector_result(rule, observation_id=observation_id, event_ids=event_ids)
    validate_detector_result(ml_result, observation_id=observation_id, event_ids=event_ids)
    hybrid = fuse_ssh_results(observation_id, rule, ml_result, event_ids=set(event_ids))
    context = apply_ssh_context(observation_id, events, raw_lines, rule,
                                ml_result, hybrid, records=context_records)
    return {"rule": rule, "ml": ml_result, "hybrid": hybrid, "context": context}

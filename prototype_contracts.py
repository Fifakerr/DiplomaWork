"""Runtime checks for offline authentication and network contracts."""

import ipaddress
import math
from datetime import datetime, timezone


DETECTOR_STATUSES = {"matched", "no_match", "unavailable"}
FUSION_STATUSES = {"finding", "no_finding", "incomplete"}


def utc_time(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be an ISO 8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("invalid ISO 8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise ValueError("timestamp must specify UTC")
    return parsed


def validate_event(event):
    required = {
        "schema_version", "event_id", "case_type", "source_id",
        "event_time_utc", "ingest_time_utc", "host", "user",
        "event_type", "raw_ref",
    }
    case_type = event.get("case_type")
    expected = required | ({"network"} if case_type == "network" else set())
    if set(event) != expected or event["schema_version"] != 1:
        raise ValueError("event contract fields or version are invalid")
    if event["case_type"] not in {"authentication", "network"}:
        raise ValueError("invalid event case type")
    if not all(isinstance(event[key], str) and event[key]
               for key in ("event_id", "source_id", "event_type", "raw_ref")):
        raise ValueError("event identifiers must be nonempty")
    utc_time(event["event_time_utc"])
    if event["ingest_time_utc"] is not None:
        utc_time(event["ingest_time_utc"])
    for key in ("host", "user"):
        if event[key] is not None and not isinstance(event[key], str):
            raise ValueError(f"invalid {key}")
    if event["event_id"] != event["raw_ref"]:
        raise ValueError("event ID must resolve to its raw source reference")
    if case_type == "network":
        network = event["network"]
        fields = {
            "orig_ip", "orig_port", "resp_ip", "resp_port", "proto",
            "conn_state", "zeek_uid",
        }
        if not isinstance(network, dict) or set(network) != fields:
            raise ValueError("network connection fields are invalid")
        for key in ("orig_ip", "resp_ip"):
            if not isinstance(network[key], str):
                raise ValueError(f"invalid {key}")
            try:
                ipaddress.ip_address(network[key])
            except (ValueError, TypeError) as exc:
                raise ValueError(f"invalid {key}") from exc
        for key in ("orig_port", "resp_port"):
            port = network[key]
            if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
                raise ValueError(f"invalid {key}")
        if network["proto"] != "tcp" or not all(
            isinstance(network[key], str) and network[key]
            for key in ("conn_state", "zeek_uid")
        ):
            raise ValueError("invalid TCP connection metadata")


def validate_detector_result(result, *, observation_id, event_ids,
                             case_type="authentication"):
    required = {
        "result_id", "observation_id", "case_type", "window_start_utc",
        "window_end_utc", "detector_id", "detector_version", "status",
        "score_type", "score", "evidence_event_ids",
    }
    if set(result) != required:
        raise ValueError("detector result contract fields are invalid")
    if result["observation_id"] != observation_id or result["case_type"] != case_type:
        raise ValueError("detector result belongs to another observation")
    if result["status"] not in DETECTOR_STATUSES:
        raise ValueError("invalid detector status")
    if result["score_type"] not in {"boolean", "candidate_score"}:
        raise ValueError("invalid detector score type")
    if not all(isinstance(result[key], str) and result[key]
               for key in ("result_id", "detector_id", "detector_version")):
        raise ValueError("detector identifiers must be nonempty")
    if utc_time(result["window_start_utc"]) > utc_time(result["window_end_utc"]):
        raise ValueError("detector window is reversed")
    score = result["score"]
    if result["status"] == "unavailable":
        if score is not None:
            raise ValueError("unavailable detector cannot have a score")
    elif isinstance(score, bool) or not isinstance(score, (int, float)) or not math.isfinite(score):
        raise ValueError("available detector needs a finite numeric score")
    if result["score_type"] == "candidate_score" and score is not None and not 0 <= score <= 1:
        raise ValueError("candidate score must lie in 0..1")
    refs = result["evidence_event_ids"]
    if not isinstance(refs, list) or len(refs) != len(set(refs)) or not set(refs) <= set(event_ids):
        raise ValueError("detector evidence reference does not resolve")


def validate_fusion_result(result, *, observation_id, event_ids):
    required = {
        "finding_id", "observation_id", "policy_version", "status",
        "priority", "rule_result_id", "ml_result_id", "disagreement",
        "reason_codes", "evidence_event_ids",
    }
    if set(result) != required or result["observation_id"] != observation_id:
        raise ValueError("hybrid result contract fields are invalid")
    if result["status"] not in FUSION_STATUSES or result["priority"] not in {
        "high", "medium", "none", "unknown"
    }:
        raise ValueError("invalid hybrid status or priority")
    if not isinstance(result["disagreement"], bool):
        raise ValueError("disagreement must be boolean")
    if not isinstance(result["reason_codes"], list) or not result["reason_codes"]:
        raise ValueError("hybrid result needs reasons")
    refs = result["evidence_event_ids"]
    if not isinstance(refs, list) or len(refs) != len(set(refs)) or not set(refs) <= set(event_ids):
        raise ValueError("hybrid evidence reference does not resolve")

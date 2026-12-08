"""Fit the registered v3 network model and score v3 development episodes.

All inputs are the complete, audited 3 December development groups. Reviewer
intent labels are joined only after model fitting and scoring; network model
targets come solely from the predeclared observable behavior labels. Outputs
are in-sample development diagnostics, not held-out evaluation.
"""

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from network_features import extract_network_features
from network_source import load_network_observations
from network_v3_behavior import fit_behavior_candidate
from network_v3_candidate import build_v3_network_finding
from ssh_auth_features_ordered import load_episode_observation
from ssh_auth_ml import MATCH_THRESHOLD, score_candidate as score_ssh_ml
from ssh_context_policy import POLICY_VERSION as SSH_CONTEXT_VERSION
from ssh_ordered import RULE_ID as SSH_BASELINE_RULE_ID, detect_ssh_bursts as detect_ssh_baseline
from ssh_v3_candidate import build_v3_ssh_finding


ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "tests/fixtures"
SSH_GROUPS = ("ssh-20261203-run04", "ssh-20261203-run05")
NETWORK_GROUPS = ("network-dev-20261203-run01", "network-dev-20261203-run03")
REVIEW_PATH = FIXTURES / "v3_independent_review_2026-12-07.json"


def _read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")


def _sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _file_hashes(names):
    return {name: _sha256(ROOT / name) for name in names}


def _review_map():
    review = _read_json(REVIEW_PATH)
    rows = review["reviews"]
    mapping = {row["case_id"]: row for row in rows}
    if len(mapping) != len(rows) or len(mapping) != 20:
        raise ValueError("v3 reviewer labels must contain 20 unique cases")
    return mapping


def _load_network_inputs():
    rows, observations_by_group, construction_intent = [], {}, {}
    for group_id in NETWORK_GROUPS:
        manifest_path = FIXTURES / f"{group_id}-episodes.json"
        source = load_network_observations(manifest_path, root=ROOT)
        if source["group_id"] != group_id or source["split"] != "development":
            raise ValueError(f"unexpected network group/split: {group_id}")
        if (source["skipped_raw_refs"] or source["unassigned_event_ids"]
                or len(source["observations"]) != 5):
            raise ValueError(f"network source incomplete: {group_id}")
        labels = _read_json(FIXTURES / f"{group_id}-construction-labels.json")
        if labels["group_id"] != group_id:
            raise ValueError(f"network label group differs: {group_id}")
        if set(labels["behavior_labels"]) != {
                item["observation_id"] for item in source["observations"]}:
            raise ValueError(f"network behavior labels incomplete: {group_id}")
        if set(labels["intent_labels"]) != {
                item["observation_id"] for item in source["observations"]}:
            raise ValueError(f"network construction intent labels incomplete: {group_id}")
        construction_intent.update(labels["intent_labels"])
        observations_by_group[group_id] = source
        for observation in source["observations"]:
            case_id = observation["observation_id"]
            rows.append({
                "observation_id": case_id,
                "group_id": group_id,
                "source_sha256": source["source_sha256"],
                "features": extract_network_features(observation["events"]),
                "behavior_label": labels["behavior_labels"][case_id],
            })
    if len(rows) != 10 or set(observations_by_group) != set(NETWORK_GROUPS):
        raise ValueError("v3 network candidate requires both registered five-case groups")
    return rows, observations_by_group, construction_intent


def _network_approvals():
    result = {}
    schedule_by_group = {
        NETWORK_GROUPS[0]: "plans/v3_network_lab_schedule_2026-12-03.json",
        NETWORK_GROUPS[1]: "plans/v3_network_recovery_lab_schedule_2026-12-03.json",
    }
    for group_id, relative in schedule_by_group.items():
        result[group_id] = _read_json(ROOT / relative)["approvals"]
    return result


def _score_network(model, observations, construction_intent, behavior_labels):
    approvals = _network_approvals()
    scored = []
    for group_id in NETWORK_GROUPS:
        source = observations[group_id]
        for observation in source["observations"]:
            case_id = observation["observation_id"]
            finding = build_v3_network_finding(
                case_id, observation["events"], model,
                approvals=approvals[group_id],
                window_start_utc=observation["window_start_utc"],
                window_end_utc=observation["window_end_utc"],
            )
            scored.append({
                "case_id": case_id,
                "group_id": group_id,
                "source_sha256": source["source_sha256"],
                "pcap_sha256": source["pcap_sha256"],
                "event_count": len(observation["events"]),
                "behavior_label": behavior_labels[case_id],
                "construction_intent_label": construction_intent[case_id],
                "features": finding["features"],
                "rule": finding["rule"],
                "ml": finding["ml"],
                "context": finding["context"],
            })
    return scored


def _load_ssh_inputs():
    items, construction_intent = [], {}
    for group_id in SSH_GROUPS:
        manifest = _read_json(FIXTURES / f"{group_id}-episodes.json")
        labels = _read_json(FIXTURES / f"{group_id}-construction-labels.json")
        if manifest["group_id"] != group_id or manifest["split"] != "development":
            raise ValueError(f"unexpected SSH group/split: {group_id}")
        if labels["group_id"] != group_id:
            raise ValueError(f"SSH construction-label group differs: {group_id}")
        if len(manifest["episodes"]) != 5:
            raise ValueError(f"SSH source group is incomplete: {group_id}")
        if set(labels["intent_labels"]) != {
                item["episode_id"] for item in manifest["episodes"]}:
            raise ValueError(f"SSH construction intent labels incomplete: {group_id}")
        construction_intent.update(labels["intent_labels"])
        for episode in manifest["episodes"]:
            items.append((group_id, episode))
    if len(items) != 10:
        raise ValueError("v3 SSH candidate requires both registered five-case groups")
    return items, construction_intent


def _ssh_schedules():
    mapping = {}
    for group_id, relative in (
        (SSH_GROUPS[0], "plans/v3_ssh_recovery_lab_schedule_2026-12-03.json"),
        (SSH_GROUPS[1], "plans/v3_ssh_recovery_lab_schedule_2026-12-03.json"),
    ):
        mapping[group_id] = _read_json(ROOT / relative)["records"]
    return mapping


def _score_ssh(construction_intent):
    baseline_model = _read_json(ROOT / "demo/ssh_ordered_candidate/model.json")
    schedules = _ssh_schedules()
    scored = []
    for group_id, episode in _load_ssh_inputs()[0]:
        case_id = episode["episode_id"]
        observation = load_episode_observation(episode, root=ROOT)
        if observation["source_sha256"] != episode["source_sha256"]:
            raise ValueError(f"SSH source hash differs from manifest: {case_id}")
        lines = observation["source_lines"]
        raw_lines = {
            event["raw_ref"]: lines[int(event["raw_ref"].rsplit("#L", 1)[1]) - 1]
            for event in observation["events"]
        }
        events = observation["events"]
        if len(events) + len(observation["skipped_raw_refs"]) != observation["source_line_count"]:
            raise ValueError(f"SSH source lines unaccounted: {case_id}")
        ml_score = score_ssh_ml(baseline_model, observation["feature_values"])
        ml_result = {
            "result_id": f"{case_id}:frozen-ssh-ml",
            "observation_id": case_id,
            "case_type": "authentication",
            "window_start_utc": observation["feature_window_start_utc"],
            "window_end_utc": observation["feature_window_end_utc"],
            "detector_id": "ssh_auth_logistic_ordered_candidate",
            "detector_version": baseline_model["model_id"],
            "status": "matched" if ml_score >= MATCH_THRESHOLD else "no_match",
            "score_type": "candidate_score",
            "score": ml_score,
            "evidence_event_ids": observation["feature_evidence_ids"],
        }
        findings = detect_ssh_baseline(events)
        v3 = build_v3_ssh_finding(
            case_id, events, raw_lines, ml_result,
            window_start_utc=observation["feature_window_start_utc"],
            window_end_utc=observation["feature_window_end_utc"],
            context_records=schedules[group_id],
        )
        scored.append({
            "case_id": case_id,
            "group_id": group_id,
            "source": observation["source"],
            "source_sha256": observation["source_sha256"],
            "construction_intent_label": construction_intent[case_id],
            "observed_failed_password_count": observation["feature_values"]["failure_count_5m"],
            "baseline_v2_rule": {
                "detector_id": SSH_BASELINE_RULE_ID,
                "status": "matched" if findings else "no_match",
                "evidence_event_ids": findings[0]["evidence_event_ids"] if findings else [],
            },
            "v3": v3,
        })
    return scored, baseline_model


def build(root=ROOT):
    root = Path(root).resolve()
    if root != ROOT:
        raise ValueError("v3 development builder currently requires the repository root")
    network_rows, network_sources, network_construction = _load_network_inputs()
    ssh_items, ssh_construction = _load_ssh_inputs()
    model = fit_behavior_candidate(network_rows)
    behavior_labels = {row["observation_id"]: row["behavior_label"]
                       for row in network_rows}
    network_scores = _score_network(model, network_sources,
                                    network_construction, behavior_labels)
    ssh_scores, baseline_ssh_model = _score_ssh(ssh_construction)
    review_map = _review_map()
    expected_ids = set(network_construction) | {
        episode["episode_id"] for _, episode in ssh_items
    }
    if set(review_map) != expected_ids:
        raise ValueError("independent review labels do not cover exactly the v3 development cases")
    for observation in network_scores:
        observation["review_intent_label"] = review_map[observation["case_id"]]["label"]
    for observation in ssh_scores:
        observation["review_intent_label"] = review_map[observation["case_id"]]["label"]
    return {
        "model": model,
        "network_scores": {
            "schema_version": 1,
            "purpose": "in-sample development diagnostics; not held-out evaluation",
            "model_id": model["model_id"],
            "model_sha256": None,
            "target_definition": model["target_definition"],
            "target_classes": model["target_classes"],
            "review_labels_used_for_fit": False,
            "observations": network_scores,
        },
        "ssh_scores": {
            "schema_version": 1,
            "purpose": "registered v3 SSH rule with frozen ML baseline on development only",
            "new_rule_id": "ssh_two_password_failures_then_success_ordered_v3",
            "context_policy_version": SSH_CONTEXT_VERSION,
            "frozen_ml_baseline_model_id": baseline_ssh_model["model_id"],
            "observations": ssh_scores,
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / "demo/v3_development_candidate")
    args = parser.parse_args(argv)
    result = build(ROOT)
    model_path = args.output_dir / "network_model.json"
    _write_json(model_path, result["model"])
    result["network_scores"]["model_sha256"] = _sha256(model_path)
    _write_json(args.output_dir / "network_scores.json", result["network_scores"])
    _write_json(args.output_dir / "ssh_scores.json", result["ssh_scores"])
    metadata = {
        "schema_version": 1,
        "built_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "development_only": True,
        "held_out_evaluation": False,
        "groups": [*SSH_GROUPS, *NETWORK_GROUPS],
        "review_file_sha256": _sha256(REVIEW_PATH),
        "network_manifests": {
            group: _sha256(FIXTURES / f"{group}-episodes.json")
            for group in NETWORK_GROUPS
        },
        "ssh_manifests": {
            group: _sha256(FIXTURES / f"{group}-episodes.json")
            for group in SSH_GROUPS
        },
        "construction_label_files": {
            group: _sha256(FIXTURES / f"{group}-construction-labels.json")
            for group in (*SSH_GROUPS, *NETWORK_GROUPS)
        },
        "schedule_files": {
            name: _sha256(ROOT / name) for name in (
                "plans/v3_ssh_recovery_lab_schedule_2026-12-03.json",
                "plans/v3_network_lab_schedule_2026-12-03.json",
                "plans/v3_network_recovery_lab_schedule_2026-12-03.json",
            )
        },
        "candidate_code_sha256": _file_hashes((
            "build_v3_development_candidate.py", "network_v3_behavior.py",
            "network_v3_candidate.py", "network_ml.py", "network_features.py",
            "network_rule.py", "network_source.py", "network_zeek.py",
            "ssh_v3_rule.py", "ssh_v3_candidate.py", "ssh_ordered.py",
            "ssh_auth_features_ordered.py", "ssh_auth_features.py",
            "ssh_auth_ml.py", "ssh_context_policy.py", "ssh_hybrid.py",
            "prototype_contracts.py",
        )),
        "model_id": result["model"]["model_id"],
        "model_sha256": result["network_scores"]["model_sha256"],
        "ssh_baseline_ml_model_id": result["ssh_scores"]["frozen_ml_baseline_model_id"],
        "ssh_baseline_ml_model_sha256": _sha256(ROOT / "demo/ssh_ordered_candidate/model.json"),
        "ssh_context_policy_version": SSH_CONTEXT_VERSION,
        "review_note": "Reviewer intent labels are joined after candidate outputs and are never detector inputs or network-model targets.",
    }
    _write_json(args.output_dir / "provenance.json", metadata)
    print(f"Network model: {result['model']['model_id']}")
    print(f"Network dev scores: {len(result['network_scores']['observations'])}")
    print(f"SSH dev scores: {len(result['ssh_scores']['observations'])}")
    print(f"Output: {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

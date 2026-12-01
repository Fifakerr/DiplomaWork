"""One-time, post-review v2 comparison on the prospectively declared lab groups."""

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from evaluate_heldout_once import score_network_groups, score_ssh
from network_context_policy import apply_network_context, validate_approval
from network_first_candidate import fit_training_model as fit_network_model
from network_source import load_network_observations
from prototype_contracts import utc_time, validate_detector_result
from ssh_auth_features_ordered import load_episode_observation as load_ordered
from ssh_auth_ml import MATCH_THRESHOLD, score_candidate
from ssh_first_prototype import _public_ref, fit_training_model as fit_ssh_v1
from ssh_hybrid import fuse_ssh_results
from ssh_ordered import RULE_ID as ORDERED_RULE_ID, detect_ssh_bursts as detect_ordered
from ssh_ordered_candidate import _digest, build_candidate


ROOT = Path(__file__).resolve().parent
FREEZE_NAME = "plans/v2_challenge_freeze_2026-12-01.json"
REVIEW_NAME = "tests/fixtures/v2_challenge_second_review_2026-12-01.json"
APPROVAL_NAME = "plans/approved_network_activity_2026-12-01.json"
SPECS = (
    ("ssh-holdout-20261201-run01", "ssh_holdout_2026-12-01_run01_episodes.json",
     "ssh_holdout_2026-12-01_run01_scenario_labels.json", "ssh"),
    ("network-holdout-20261201-run01", "network_holdout_2026-12-01_run01_episodes.json",
     "network_holdout_2026-12-01_run01_scenario_labels.json", "network"),
)
CASE_IDS = ("S2-A", "S2-B", "S2-C", "S2-D", "S2-E",
            "N2-A", "N2-B", "N2-C", "N2-D", "N2-E")
LABELS = {"benign", "benign_unusual", "simulated_attack", "uncertain"}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_freeze(root):
    freeze = read_json(root / FREEZE_NAME)
    if freeze["planned_groups"] != [spec[0] for spec in SPECS]:
        raise ValueError("v2 challenge group plan changed")
    for name, expected in freeze["sha256"].items():
        if digest(root / name) != expected:
            raise ValueError(f"frozen plan or code changed: {name}")
    return freeze


def score_ssh_versions(root, model_v1, model_v2):
    v1 = score_ssh(root, [SPECS[0]], model_v1)
    manifest = read_json(root / "tests/fixtures" / SPECS[0][1])
    if [item["episode_id"] for item in manifest["episodes"]] != list(CASE_IDS[:5]):
        raise ValueError("SSH case plan changed")
    rule_version = _digest(root, ("ssh_ordered.py",))
    rows = []
    for original, item in zip(v1, manifest["episodes"]):
        observation = load_ordered(item, root=root)
        if (original["case_id"] != item["episode_id"]
                or observation["source_sha256"] != original["source_sha256"]):
            raise ValueError("SSH v1 and v2 sources differ")
        source, source_id = observation["source"], original["source_id"]
        observation_id = original["observation_id"]
        event_ids = {_public_ref(event["raw_ref"], source, source_id)
                     for event in observation["events"]}
        findings = detect_ordered(observation["events"])
        if len(findings) > 1:
            raise ValueError("more than one ordered SSH finding")
        common = {
            "observation_id": observation_id, "case_type": "authentication",
            "window_start_utc": observation["feature_window_start_utc"],
            "window_end_utc": observation["feature_window_end_utc"],
        }
        rule = {
            **common, "result_id": f"{observation_id}:ordered-rule",
            "detector_id": ORDERED_RULE_ID, "detector_version": rule_version,
            "status": "matched" if findings else "no_match",
            "score_type": "boolean", "score": 1 if findings else 0,
            "evidence_event_ids": [
                _public_ref(ref, source, source_id)
                for finding in findings for ref in finding["evidence_event_ids"]
            ],
        }
        score = score_candidate(model_v2, observation["feature_values"])
        ml = {
            **common, "result_id": f"{observation_id}:ordered-ml",
            "detector_id": "ssh_auth_logistic_ordered_candidate",
            "detector_version": model_v2["model_id"],
            "status": "matched" if score >= MATCH_THRESHOLD else "no_match",
            "score_type": "candidate_score", "score": score,
            "evidence_event_ids": [
                _public_ref(ref, source, source_id)
                for ref in observation["feature_evidence_ids"]
            ],
        }
        validate_detector_result(rule, observation_id=observation_id, event_ids=event_ids)
        validate_detector_result(ml, observation_id=observation_id, event_ids=event_ids)
        fusion = fuse_ssh_results(observation_id, rule, ml, event_ids=event_ids)
        original["ordered_features"] = observation["feature_values"]
        original["v2_rule"] = rule
        original["v2_ml"] = ml
        original["v2_hybrid"] = fusion
        rows.append(original)
    return rows


def score_network_context(root, model):
    rows = score_network_groups(root, [SPECS[1]], model)
    manifest = root / "tests/fixtures" / SPECS[1][1]
    source = load_network_observations(manifest, root=root)
    events_by_id = {item["observation_id"]: item["events"]
                    for item in source["observations"]}
    schedule = read_json(root / APPROVAL_NAME)
    approvals = schedule["approvals"]
    if (schedule["schema_version"] != 1 or len(approvals) != 2
            or len({item["context_id"] for item in approvals}) != 2):
        raise ValueError("predeclared lab approval schedule changed")
    for approval in approvals:
        validate_approval(approval)
    if [row["case_id"] for row in rows] != list(CASE_IDS[5:]):
        raise ValueError("network case plan changed")
    for row in rows:
        case_id = row["case_id"]
        events = events_by_id[case_id]
        ml = {
            "result_id": f"{case_id}:network-ml",
            "observation_id": case_id, "status": row["ml"]["status"],
            "evidence_event_ids": row["ml"]["evidence_event_ids"],
        }
        row["context"] = select_context(case_id, events, row["rule"], ml, approvals)
        row["matching_approval_ref"] = row["context"]["context_ref"]
    return rows


def select_context(case_id, events, rule, ml, approvals):
    """Match the schedule to observed traffic, never a scenario or case label."""
    attempted = [apply_network_context(case_id, events, rule, ml, approval)
                 for approval in approvals]
    matches = [item for item in attempted
               if item["context_status"] == "approved_matching"]
    if len(matches) > 1:
        raise ValueError(f"multiple approval records match {case_id}")
    return matches[0] if matches else apply_network_context(case_id, events, rule, ml)


def prediction(row, detector):
    if detector == "context":
        return row["context"]["status"] == "needs_review"
    if detector in {"hybrid", "v2_hybrid"}:
        return row[detector]["status"] == "finding"
    return row[detector]["status"] == "matched"


def confusion(rows, detector):
    counts = Counter()
    for row in rows:
        actual = row["review_label"] == "simulated_attack"
        predicted = prediction(row, detector)
        counts["TP" if actual and predicted else
               "FP" if predicted else "FN" if actual else "TN"] += 1
    return {key: counts[key] for key in ("TP", "FP", "TN", "FN")}


def join_review(root, scored):
    review = read_json(root / REVIEW_NAME)
    items = review["reviews"]
    if (len(items) != 10 or [item["case_id"] for item in items] != list(CASE_IDS)
            or [row["case_id"] for row in scored] != list(CASE_IDS)):
        raise ValueError("review or score coverage differs from plan")
    construction = {}
    latest_capture = None
    for group_id, manifest_name, labels_name, _ in SPECS:
        manifest = read_json(root / "tests/fixtures" / manifest_name)
        labels = read_json(root / "tests/fixtures" / labels_name)
        if manifest["group_id"] != group_id or labels["group_id"] != group_id:
            raise ValueError("source or construction group differs")
        construction.update(labels["labels"])
        latest = max(utc_time(item["end_utc"]) for item in manifest["episodes"])
        latest_capture = max(latest_capture, latest) if latest_capture else latest
    combined = []
    for row, item in zip(scored, items):
        if (item["label"] not in LABELS
                or not all(isinstance(item.get(key), str) and item[key].strip()
                           for key in ("basis", "reviewer_id", "reviewed_at_utc"))
                or utc_time(item["reviewed_at_utc"]) <= latest_capture):
            raise ValueError(f"incomplete or premature review: {row['case_id']}")
        combined.append({
            **row,
            "review_label": item["label"],
            "construction_label": construction[row["case_id"]],
            "review_agrees_with_construction": item["label"] == construction[row["case_id"]],
            "review_basis": item["basis"],
            "reviewer_id": item["reviewer_id"],
            "reviewed_at_utc": item["reviewed_at_utc"],
        })
    included = [row for row in combined
                if row["review_label"] != "uncertain"
                and row["review_agrees_with_construction"]]
    summary = {}
    for modality, detectors in (("ssh", ("rule", "ml", "hybrid",
                                        "v2_rule", "v2_ml", "v2_hybrid")),
                                ("network", ("rule", "ml", "context"))):
        rows = [row for row in included if row["modality"] == modality]
        summary[modality] = {
            "included": len(rows),
            "excluded": sum(item["modality"] == modality for item in combined) - len(rows),
            "detectors": {name: confusion(rows, name) for name in detectors},
        }
    return {
        "schema_version": 1,
        "purpose": "descriptive prospective lab challenge, not operational accuracy",
        "review_provenance": review["provenance"],
        "review_sha256": digest(root / REVIEW_NAME),
        "summary": summary,
        "cases": combined,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / "demo/v2_challenge_2026-12-01")
    args = parser.parse_args(argv)
    if not (ROOT / REVIEW_NAME).is_file():
        raise FileNotFoundError("review is required before scoring")
    output_dir = args.output_dir.resolve()
    if any((output_dir / name).exists() for name in ("findings.json", "comparison.json")):
        raise FileExistsError("one-time v2 challenge scoring is already closed")
    freeze = verify_freeze(ROOT)
    model_v1 = fit_ssh_v1(ROOT)
    model_v2 = build_candidate(ROOT)["model"]
    network_model = fit_network_model(ROOT)
    scored = score_ssh_versions(ROOT, model_v1, model_v2)
    scored.extend(score_network_context(ROOT, network_model))
    # Reviewer and construction labels are first opened after all scores exist.
    comparison = join_review(ROOT, scored)
    findings = {
        "schema_version": 1,
        "purpose": "label-free frozen v1/v2 and network-context challenge results",
        "freeze_sha256": digest(ROOT / FREEZE_NAME),
        "approval_schedule_sha256": digest(ROOT / APPROVAL_NAME),
        "ssh_v1_model_id": model_v1["model_id"],
        "ssh_v2_model_id": model_v2["model_id"],
        "network_model_id": network_model["model_id"],
        "scored_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "cases": scored,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, value in (("findings.json", findings), ("comparison.json", comparison)):
        (output_dir / name).write_text(
            json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    print(json.dumps(comparison["summary"], ensure_ascii=False, indent=2))
    print(f"Results: {output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

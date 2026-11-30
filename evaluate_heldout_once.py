"""One declared, offline comparison of four frozen laboratory challenge groups.

No held-out labels enter model fitting or detector scoring. The output is a
selected-case description, not an operational accuracy estimate.
"""

import argparse
import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from extract_network_features import build_feature_dataset
from network_first_candidate import fit_training_model as fit_network_model
from network_ml import MATCH_THRESHOLD as NETWORK_ML_THRESHOLD
from network_ml import score_candidate as score_network
from prototype_contracts import utc_time
from replay_network import replay
from ssh_auth_features import load_episode_observation
from ssh_first_prototype import _detector_result, _public_ref
from ssh_first_prototype import fit_training_model as fit_ssh_model
from ssh_hybrid import fuse_ssh_results


ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "tests/fixtures"
FREEZE = ROOT / "plans/heldout_freeze_2026-11-30.json"
REVIEW = FIXTURES / "heldout_second_review_2026-11-30.json"
GROUPS = (
    ("ssh-holdout-20261130-run01", "ssh_holdout_2026-11-30_run01_episodes.json",
     "ssh_holdout_2026-11-30_run01_scenario_labels.json", "ssh"),
    ("ssh-holdout-20261130-run02", "ssh_holdout_2026-11-30_run02_episodes.json",
     "ssh_holdout_2026-11-30_run02_scenario_labels.json", "ssh"),
    ("network-holdout-20261130-run01", "network_holdout_2026-11-30_run01_episodes.json",
     "network_holdout_2026-11-30_run01_scenario_labels.json", "network"),
    ("network-holdout-20261130-run02", "network_holdout_2026-11-30_run02_episodes.json",
     "network_holdout_2026-11-30_run02_scenario_labels.json", "network"),
)
LABELS = {"benign", "benign_unusual", "simulated_attack", "uncertain"}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def verify_freeze(root):
    freeze = read_json(root / "plans/heldout_freeze_2026-11-30.json")
    if freeze["planned_groups"] != [spec[0] for spec in GROUPS]:
        raise ValueError("held-out group plan changed")
    for name, expected in freeze["detector_code_sha256"].items():
        actual = hashlib.sha256((root / name).read_bytes()).hexdigest()
        if actual != expected:
            raise ValueError(f"frozen detector code changed: {name}")
    return freeze


def score_ssh(root, specs, model):
    rows = []
    rule_version = "sha256:" + hashlib.sha256((root / "ssh_rule.py").read_bytes()).hexdigest()
    for group_id, manifest_name, _, modality in specs:
        if modality != "ssh":
            raise ValueError("wrong SSH group")
        manifest = read_json(root / "tests/fixtures" / manifest_name)
        if manifest["group_id"] != group_id or manifest["split"] != "held_out_test":
            raise ValueError(f"SSH group or split changed: {group_id}")
        if len(manifest["episodes"]) != 5:
            raise ValueError(f"SSH group is incomplete: {group_id}")
        for item in manifest["episodes"]:
            observation = load_episode_observation(item, root=root)
            if observation["source_sha256"] != item["source_sha256"]:
                raise ValueError(f"SSH source hash changed: {item['episode_id']}")
            source_id = "SRC-" + observation["source_sha256"][:12].upper()
            observation_id = "OBS-" + observation["source_sha256"][:12].upper()
            event_ids = {
                _public_ref(event["raw_ref"], observation["source"], source_id)
                for event in observation["events"]
            }
            rule, ml = _detector_result(
                observation_id, observation["source"], source_id,
                observation, model, rule_version,
            )
            hybrid = fuse_ssh_results(observation_id, rule, ml, event_ids=event_ids)
            rows.append({
                "case_id": item["episode_id"], "group_id": group_id,
                "modality": "ssh", "source": observation["source"],
                "source_sha256": observation["source_sha256"],
                "source_id": source_id, "observation_id": observation_id,
                "event_count": len(observation["events"]),
                "skipped_source_line_count": len(observation["skipped_raw_refs"]),
                "features": observation["feature_values"],
                "rule": rule, "ml": ml, "hybrid": hybrid,
            })
    return rows


def score_network_groups(root, specs, model):
    manifests = [root / "tests/fixtures" / spec[1] for spec in specs]
    dataset = build_feature_dataset(manifests, root=root)
    if dataset["feature_set_version"] != model["feature_set_version"]:
        raise ValueError("network feature version changed")
    rows = []
    for group, spec, manifest_path in zip(dataset["groups"], specs, manifests):
        group_id = spec[0]
        if (spec[3] != "network" or group["group_id"] != group_id
                or group["split"] != "held_out_test"
                or len(group["observations"]) != 5):
            raise ValueError(f"network group or split changed: {group_id}")
        rule_output = replay(manifest_path, root=root)
        if (rule_output["group_id"] != group_id
                or rule_output["source_sha256"] != group["source_sha256"]
                or rule_output["skipped_raw_refs"]
                or rule_output["unassigned_event_ids"]):
            raise ValueError(f"incomplete network replay: {group_id}")
        rule_rows = {row["observation_id"]: row for row in rule_output["observations"]}
        if set(rule_rows) != {row["observation_id"] for row in group["observations"]}:
            raise ValueError(f"network rule and ML cases differ: {group_id}")
        for row in group["observations"]:
            case_id = row["observation_id"]
            rule_row = rule_rows[case_id]
            if (row["window_start_utc"] != rule_row["window_start_utc"]
                    or row["window_end_utc"] != rule_row["window_end_utc"]
                    or len(row["evidence_event_ids"]) != len(rule_row["events"])):
                raise ValueError(f"network rule and ML observations differ: {case_id}")
            score = score_network(
                model, row["features"],
                feature_set_version=dataset["feature_set_version"],
            )
            rows.append({
                "case_id": case_id, "group_id": group_id, "modality": "network",
                "source": group["source"], "source_sha256": group["source_sha256"],
                "pcap_sha256": group["pcap_sha256"],
                "source_id": group["source_id"], "observation_id": case_id,
                "event_count": len(rule_row["events"]),
                "skipped_source_line_count": 0,
                "features": row["features"],
                "rule": rule_row["rule_result"],
                "ml": {
                    "status": "matched" if score >= NETWORK_ML_THRESHOLD else "no_match",
                    "score": score, "score_type": "candidate_score",
                    "evidence_event_ids": row["evidence_event_ids"],
                    "model_id": model["model_id"],
                },
            })
    return rows


def positive(row, detector):
    return row[f"{detector}_status"] == (
        "finding" if detector == "hybrid" else "matched"
    )


def confusion(rows, detector):
    counts = Counter()
    for row in rows:
        truth = row["review_label"] == "simulated_attack"
        predicted = positive(row, detector)
        counts["TP" if truth and predicted else
               "FP" if predicted else "FN" if truth else "TN"] += 1
    return {key: counts[key] for key in ("TP", "FP", "TN", "FN")}


def join_review(root, scored):
    review = read_json(root / "tests/fixtures/heldout_second_review_2026-11-30.json")
    items = review["reviews"]
    review_ids = [item["case_id"] for item in items]
    scored_ids = [row["case_id"] for row in scored]
    if (len(scored_ids) != 20 or len(scored_ids) != len(set(scored_ids))
            or len(review_ids) != 20 or len(review_ids) != len(set(review_ids))
            or set(scored_ids) != set(review_ids)):
        raise ValueError("review and scored cases differ")
    by_id = {item["case_id"]: item for item in items}
    construction = {}
    for group_id, _, label_name, _ in GROUPS:
        label_record = read_json(root / "tests/fixtures" / label_name)
        if label_record["group_id"] != group_id:
            raise ValueError(f"construction group changed: {group_id}")
        group_ids = {row["case_id"] for row in scored if row["group_id"] == group_id}
        if set(label_record["labels"]) != group_ids:
            raise ValueError(f"construction cases differ: {group_id}")
        construction.update(label_record["labels"])
    comparison_rows = []
    for row in scored:
        item = by_id[row["case_id"]]
        if (item["label"] not in LABELS
                or not all(isinstance(item.get(key), str) and item[key].strip()
                           for key in ("basis", "reviewer_id", "reviewed_at_utc"))):
            raise ValueError(f"incomplete review: {row['case_id']}")
        utc_time(item["reviewed_at_utc"])
        comparison_rows.append({
            "case_id": row["case_id"], "group_id": row["group_id"],
            "modality": row["modality"], "review_label": item["label"],
            "construction_label": construction[row["case_id"]],
            "review_agrees_with_construction": item["label"] == construction[row["case_id"]],
            "review_basis": item["basis"], "reviewer_id": item["reviewer_id"],
            "reviewed_at_utc": item["reviewed_at_utc"],
            "rule_status": row["rule"]["status"],
            "rule_evidence_event_ids": row["rule"]["evidence_event_ids"],
            "ml_status": row["ml"]["status"], "ml_score": row["ml"]["score"],
            "ml_evidence_event_ids": row["ml"]["evidence_event_ids"],
            **({"hybrid_status": row["hybrid"]["status"],
                "hybrid_evidence_event_ids": row["hybrid"]["evidence_event_ids"]}
               if row["modality"] == "ssh" else {}),
        })
    included = [row for row in comparison_rows
                if row["review_label"] != "uncertain"
                and row["review_agrees_with_construction"]]
    summary = {}
    for modality, detectors in (("ssh", ("rule", "ml", "hybrid")),
                                ("network", ("rule", "ml"))):
        subset = [row for row in included if row["modality"] == modality]
        summary[modality] = {
            "included": len(subset),
            "excluded": sum(row["modality"] == modality for row in comparison_rows) - len(subset),
            "review_label_counts": dict(sorted(Counter(row["review_label"] for row in subset).items())),
            "detectors": {name: confusion(subset, name) for name in detectors},
            "rule_ml_disagreements": sum(row["rule_status"] != row["ml_status"] for row in subset),
        }
    return {
        "schema_version": 1,
        "purpose": "descriptive selected-case comparison, not an operational accuracy estimate",
        "review_provenance": review["provenance"],
        "review_sha256": hashlib.sha256(
            (root / "tests/fixtures/heldout_second_review_2026-11-30.json").read_bytes()
        ).hexdigest(),
        "summary": summary, "cases": comparison_rows,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / "demo/heldout_2026-11-30")
    args = parser.parse_args(argv)
    output_dir = args.output_dir.resolve()
    if any((output_dir / name).exists() for name in ("findings.json", "comparison.json")):
        raise FileExistsError("held-out results already exist; one-time scoring is closed")
    freeze = verify_freeze(ROOT)
    ssh_model = fit_ssh_model(ROOT)
    network_model = fit_network_model(ROOT)
    scored = score_ssh(ROOT, GROUPS[:2], ssh_model)
    scored.extend(score_network_groups(ROOT, GROUPS[2:], network_model))
    if [row["case_id"] for row in scored] != [
        case_id for prefix in ("H01", "H02", "NH01", "NH02")
        for case_id in (f"{prefix}-{letter}" for letter in "ABCDE")
    ]:
        raise ValueError("held-out case order or coverage changed")
    # Scores are final before any reviewer or construction labels are read.
    comparison = join_review(ROOT, scored)
    findings = {
        "schema_version": 1,
        "purpose": "label-free frozen detector output for four held-out challenge groups",
        "baseline_commit_before_capture": freeze["baseline_commit_before_capture"],
        "detector_code_sha256": freeze["detector_code_sha256"],
        "ssh_model_id": ssh_model["model_id"],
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

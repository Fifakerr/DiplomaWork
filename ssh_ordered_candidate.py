"""Fit and display the post-test SSH ordering candidate on development/validation only."""

import argparse
import hashlib
import json
from pathlib import Path

from prototype_contracts import validate_detector_result
from ssh_auth_features_ordered import load_episode_observation
from ssh_auth_ml import MATCH_THRESHOLD, fit_candidate, score_candidate
from ssh_first_prototype import _load_registry, _public_ref, _training_rows
from ssh_hybrid import POLICY_VERSION, fuse_ssh_results
from ssh_ordered import ORDERING_POLICY_VERSION, RULE_ID, detect_ssh_bursts


ROOT = Path(__file__).resolve().parent


def _digest(root, names):
    digest = hashlib.sha256()
    for name in names:
        digest.update(name.encode("ascii") + b"\0")
        digest.update((root / name).read_bytes())
    return "sha256:" + digest.hexdigest()


def build_candidate(root=ROOT):
    root = Path(root).resolve()
    manifest, labels, entries = _load_registry(root)
    included = [item for item in manifest["episodes"]
                if entries[item["episode_id"]]["split"] in {"development", "validation"}]
    if len(included) != 15 or any(item["episode_id"].startswith(("H01", "H02"))
                                   for item in included):
        raise ValueError("candidate-v2 input is not the original 15-case registry")
    observations = [load_episode_observation(item, root=root) for item in included]
    training_rows = _training_rows(observations, manifest, labels, entries)
    model = fit_candidate(training_rows)
    rule_version = _digest(root, ("ssh_ordered.py",))
    feature_version = _digest(root, ("ssh_auth_features_ordered.py", "ssh_ordered.py"))
    scored = []
    for item, observation in zip(included, observations):
        episode_id = item["episode_id"]
        source = observation["source"]
        source_id = "SRC-" + observation["source_sha256"][:12].upper()
        observation_id = "OBS-" + observation["source_sha256"][:12].upper()
        event_ids = {_public_ref(event["raw_ref"], source, source_id)
                     for event in observation["events"]}
        findings = detect_ssh_bursts(observation["events"])
        if len(findings) > 1:
            raise ValueError(f"multiple rule findings in {episode_id}")
        common = {
            "observation_id": observation_id, "case_type": "authentication",
            "window_start_utc": observation["feature_window_start_utc"],
            "window_end_utc": observation["feature_window_end_utc"],
        }
        rule = {
            **common, "result_id": f"{observation_id}:ordered-rule",
            "detector_id": RULE_ID, "detector_version": rule_version,
            "status": "matched" if findings else "no_match",
            "score_type": "boolean", "score": 1 if findings else 0,
            "evidence_event_ids": [
                _public_ref(ref, source, source_id)
                for finding in findings for ref in finding["evidence_event_ids"]
            ],
        }
        score = score_candidate(model, observation["feature_values"])
        ml = {
            **common, "result_id": f"{observation_id}:ordered-ml",
            "detector_id": "ssh_auth_logistic_ordered_candidate",
            "detector_version": model["model_id"],
            "status": "matched" if score >= MATCH_THRESHOLD else "no_match",
            "score_type": "candidate_score", "score": score,
            "evidence_event_ids": [
                _public_ref(ref, source, source_id)
                for ref in observation["feature_evidence_ids"]
            ],
        }
        validate_detector_result(rule, observation_id=observation_id, event_ids=event_ids)
        validate_detector_result(ml, observation_id=observation_id, event_ids=event_ids)
        hybrid = fuse_ssh_results(observation_id, rule, ml, event_ids=event_ids)
        scored.append({
            "observation_id": observation_id, "source_id": source_id,
            "source_sha256": observation["source_sha256"],
            "features": observation["feature_values"],
            "ordering_policy_version": ORDERING_POLICY_VERSION,
            "rule_result": rule, "ml_result": ml, "hybrid_result": hybrid,
        })
    # Labels of validation cases are joined only after all candidate scores exist.
    evaluation = []
    for item, row in zip(included, scored):
        episode_id = item["episode_id"]
        evaluation.append({
            "episode_id": episode_id,
            "observation_id": row["observation_id"],
            "split": entries[episode_id]["split"],
            "label": labels[episode_id],
            "rule_status": row["rule_result"]["status"],
            "ml_status": row["ml_result"]["status"],
            "hybrid_status": row["hybrid_result"]["status"],
        })
    findings = {
        "schema_version": 1, "case_type": "authentication",
        "purpose": "post-test engineering candidate on development and validation only",
        "rule_version": rule_version,
        "feature_version": feature_version,
        "model_id": model["model_id"],
        "fusion_policy_version": POLICY_VERSION,
        "observations": scored,
    }
    return {
        "model": model, "findings": findings,
        "evaluation": {
            "schema_version": 1,
            "purpose": "internal selected-case engineering comparison, not held-out evidence",
            "development_count": sum(row["split"] == "development" for row in evaluation),
            "validation_count": sum(row["split"] == "validation" for row in evaluation),
            "held_out_count": 0,
            "episodes": evaluation,
        },
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / "demo/ssh_ordered_candidate")
    args = parser.parse_args(argv)
    result = build_candidate(ROOT)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name, value in result.items():
        (args.output_dir / f"{name}.json").write_text(
            json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    print(f"Scored {len(result['findings']['observations'])} development/validation SSH cases")
    print(f"Model: {result['model']['model_id']}")
    print(f"Results: {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

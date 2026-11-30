"""Build the first offline network rule-versus-ML comparison."""

import argparse
import html
import json
from pathlib import Path

from extract_network_features import build_feature_dataset
from network_ml import DETECTOR_ID, MATCH_THRESHOLD, fit_candidate, score_candidate
from prototype_contracts import utc_time, validate_detector_result
from replay_network import replay


ROOT = Path(__file__).resolve().parent
TRAINING_GROUPS = (
    (
        "network-dev-20261127-run02",
        "network_dev_episodes_2026-11-27.json",
        "network_dev_scenario_labels_2026-11-27.json",
        None,
    ),
    (
        "network-dev-20261127-nd02-run01",
        "network_nd02_episodes_2026-11-27.json",
        "network_nd02_scenario_labels_2026-11-27.json",
        "network_nd02_second_review_2026-11-28.json",
    ),
)
VALIDATION_GROUP = (
    "network-val-20261128-nd03-run01",
    "network_nd03_episodes_2026-11-28.json",
    "network_nd03_scenario_labels_2026-11-28.json",
    "network_nd03_second_review_2026-11-28.json",
)
EXPECTED_TRAINING_IDS = {
    "ND01-A", "ND01-B", "ND01-C",
    "ND02-A", "ND02-B", "ND02-C", "ND02-D", "ND02-E",
}
ALLOWED_LABELS = {"benign", "benign_unusual", "simulated_attack"}


def _read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")


def _manifest_path(root, group_spec):
    return root / "tests/fixtures" / group_spec[1]


def _group_labels(root, group_spec, observation_ids):
    group_id, _, label_file, review_file = group_spec
    fixture_root = root / "tests/fixtures"
    construction = _read_json(fixture_root / label_file)
    labels = construction["labels"]
    if construction.get("group_id") != group_id or set(labels) != set(observation_ids):
        raise ValueError(f"incomplete construction labels for {group_id}")
    if set(labels.values()) - ALLOWED_LABELS:
        raise ValueError(f"unsupported scenario label for {group_id}")
    if review_file is None:
        return labels, "construction_only"
    review = _read_json(fixture_root / review_file)
    rows = review["reviews"]
    ids = [row["observation_id"] for row in rows]
    if review.get("group_id") != group_id or len(ids) != len(set(ids)) or set(ids) != set(labels):
        raise ValueError(f"incomplete second review for {group_id}")
    for row in rows:
        if row["label"] != labels[row["observation_id"]]:
            raise ValueError(f"disputed second review: {row['observation_id']}")
        if not all(isinstance(row[key], str) and row[key].strip()
                   for key in ("reviewer_id", "basis")):
            raise ValueError(f"incomplete reviewer metadata: {row['observation_id']}")
        utc_time(row["reviewed_at_utc"])
    return labels, "reviewer_agreed"


def fit_training_model(root=ROOT):
    """Read only ND01/ND02 development sources and label records."""
    root = Path(root).resolve()
    manifests = [_manifest_path(root, spec) for spec in TRAINING_GROUPS]
    dataset = build_feature_dataset(manifests, root=root)
    examples = []
    for group, spec in zip(dataset["groups"], TRAINING_GROUPS):
        if group["group_id"] != spec[0] or group["split"] != "development_engineering_only":
            raise ValueError("network training group or split changed")
        ids = [row["observation_id"] for row in group["observations"]]
        labels, provenance = _group_labels(root, spec, ids)
        for row in group["observations"]:
            observation_id = row["observation_id"]
            examples.append({
                "observation_id": observation_id,
                "group_id": group["group_id"],
                "source_sha256": group["source_sha256"],
                "features": row["features"],
                "target": int(labels[observation_id] == "simulated_attack"),
                "label_provenance": provenance,
            })
    if {row["observation_id"] for row in examples} != EXPECTED_TRAINING_IDS:
        raise ValueError("frozen network training observations changed")
    return fit_candidate(examples, feature_set_version=dataset["feature_set_version"])


def build_prototype(root=ROOT):
    """Score the frozen groups, then join separate labels for description."""
    root = Path(root).resolve()
    model = fit_training_model(root)
    specs = (*TRAINING_GROUPS, VALIDATION_GROUP)
    manifests = [_manifest_path(root, spec) for spec in specs]
    dataset = build_feature_dataset(manifests, root=root)
    if dataset["feature_set_version"] != model["feature_set_version"]:
        raise ValueError("network feature-set version changed after fitting")
    analyst_rows = []
    rule_versions = set()
    for group, spec, manifest in zip(dataset["groups"], specs, manifests):
        if group["group_id"] != spec[0]:
            raise ValueError("network scoring group changed")
        expected_split = "validation" if spec == VALIDATION_GROUP else "development_engineering_only"
        if group["split"] != expected_split:
            raise ValueError("network scoring split changed")
        rule_output = replay(manifest, root=root)
        if (rule_output["group_id"] != group["group_id"]
                or rule_output["source_sha256"] != group["source_sha256"]):
            raise ValueError("rule and ML sources differ")
        if rule_output["skipped_raw_refs"] or rule_output["unassigned_event_ids"]:
            raise ValueError("rule replay has incomplete source rows")
        rule_rows = {row["observation_id"]: row for row in rule_output["observations"]}
        if set(rule_rows) != {row["observation_id"] for row in group["observations"]}:
            raise ValueError("rule and ML observations differ")
        for row in group["observations"]:
            observation_id = row["observation_id"]
            rule_row = rule_rows[observation_id]
            if (rule_row["window_start_utc"] != row["window_start_utc"]
                    or rule_row["window_end_utc"] != row["window_end_utc"]):
                raise ValueError("rule and ML observation bounds differ")
            event_ids = set(row["evidence_event_ids"])
            rule_result = rule_row["rule_result"]
            validate_detector_result(rule_result, observation_id=observation_id,
                                     event_ids=event_ids, case_type="network")
            rule_versions.add(rule_result["detector_version"])
            score = score_candidate(
                model, row["features"],
                feature_set_version=dataset["feature_set_version"],
            )
            ml_result = {
                "result_id": f"{observation_id}:network-ml",
                "observation_id": observation_id,
                "case_type": "network",
                "window_start_utc": row["window_start_utc"],
                "window_end_utc": row["window_end_utc"],
                "detector_id": DETECTOR_ID,
                "detector_version": model["model_id"],
                "status": "matched" if score >= MATCH_THRESHOLD else "no_match",
                "score_type": "candidate_score",
                "score": score,
                "evidence_event_ids": row["evidence_event_ids"],
            }
            validate_detector_result(ml_result, observation_id=observation_id,
                                     event_ids=event_ids, case_type="network")
            analyst_rows.append({
                "observation_id": observation_id,
                "group_id": group["group_id"],
                "split": group["split"],
                "source_id": group["source_id"],
                "source": group["source"],
                "source_sha256": group["source_sha256"],
                "window_start_utc": row["window_start_utc"],
                "window_end_utc": row["window_end_utc"],
                "features": row["features"],
                "events": rule_row["events"],
                "rule_result": rule_result,
                "ml_result": ml_result,
                "disagreement": rule_result["status"] != ml_result["status"],
            })
    if len(rule_versions) != 1:
        raise ValueError("network rule version differs across groups")
    findings = {
        "schema_version": 1,
        "case_type": "network",
        "model_id": model["model_id"],
        "feature_set_version": dataset["feature_set_version"],
        "rule_version": next(iter(rule_versions)),
        "observations": analyst_rows,
    }

    # All scoring is complete before validation labels are read here.
    evaluation_rows = []
    by_id = {row["observation_id"]: row for row in analyst_rows}
    for spec in specs:
        group_id = spec[0]
        rows = [row for row in analyst_rows if row["group_id"] == group_id]
        labels, provenance = _group_labels(
            root, spec, [row["observation_id"] for row in rows]
        )
        for observation_id in sorted(labels):
            row = by_id[observation_id]
            evaluation_rows.append({
                "observation_id": observation_id,
                "group_id": group_id,
                "split": row["split"],
                "scenario_label": labels[observation_id],
                "label_provenance": provenance,
                "rule_status": row["rule_result"]["status"],
                "ml_status": row["ml_result"]["status"],
                "ml_score": row["ml_result"]["score"],
                "disagreement": row["disagreement"],
            })
    evaluation = {
        "schema_version": 1,
        "purpose": "descriptive selected-case comparison, not an accuracy estimate",
        "training_count": len(model["training_observation_ids"]),
        "validation_count": sum(row["split"] == "validation" for row in evaluation_rows),
        "held_out_count": 0,
        "limitations": [
            "Eight development episodes and six selected validation episodes come from one loopback VM.",
            "ND01 training labels have no independent second review.",
            "ND03 features, rule outputs, and labels were inspected before network ML design.",
            "Network metadata does not establish operator authorisation.",
            "The ML score is uncalibrated; no held-out network test exists.",
        ],
        "episodes": evaluation_rows,
    }
    return {"model": model, "findings": findings, "evaluation": evaluation}


def render_html(findings):
    """Show label-free detector results with source-line evidence."""
    h = lambda value: html.escape(str(value), quote=True)
    summary = []
    details = []
    for row in findings["observations"]:
        observation_id = row["observation_id"]
        rule, ml = row["rule_result"], row["ml_result"]
        summary.append(
            "<tr>"
            f"<td><a href='#{h(observation_id)}'>{h(observation_id)}</a></td>"
            f"<td>{h(row['split'])}</td>"
            f"<td>{h(row['features']['connection_count'])}</td>"
            f"<td>{h(row['features']['distinct_destination_port_count'])}</td>"
            f"<td>{h(rule['status'])}</td>"
            f"<td>{ml['score']:.3f} · {h(ml['status'])}</td>"
            f"<td>{'yes' if row['disagreement'] else 'no'}</td>"
            "</tr>"
        )
        evidence = set(rule["evidence_event_ids"])
        event_rows = []
        for event in row["events"]:
            network = event["network"]
            event_rows.append(
                "<tr>"
                f"<td><code>{h(event['event_id'])}</code></td>"
                f"<td>{h(event['event_time_utc'])}</td>"
                f"<td>{h(network['orig_ip'])}:{h(network['orig_port'])}</td>"
                f"<td>{h(network['resp_ip'])}:{h(network['resp_port'])}</td>"
                f"<td>{h(network['conn_state'])}</td>"
                f"<td>{'yes' if event['event_id'] in evidence else ''}</td>"
                "</tr>"
            )
        details.append(
            f"<section id='{h(observation_id)}'><h2>{h(observation_id)}</h2>"
            f"<p>Group: <code>{h(row['group_id'])}</code>; source: "
            f"<code>{h(row['source'])}</code>; SHA-256: "
            f"<code>{h(row['source_sha256'])}</code>.</p>"
            f"<p>Rule: {h(rule['status'])}; ML: {h(ml['status'])} "
            f"({ml['score']:.6f}); model: <code>{h(ml['detector_version'])}</code>.</p>"
            "<details><summary>Features and source events</summary>"
            f"<pre>{h(json.dumps(row['features'], indent=2))}</pre>"
            "<table><thead><tr><th>Source ref</th><th>UTC start</th>"
            "<th>Origin</th><th>Responder</th><th>State</th>"
            "<th>Rule evidence</th></tr></thead><tbody>"
            + "".join(event_rows) + "</tbody></table></details></section>"
        )
    return (
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Offline network candidate</title>"
        "<style>body{font:15px system-ui;max-width:1200px;margin:2rem auto;"
        "padding:0 1rem;color:#17212b;background:#f8fafc}table{border-collapse:collapse;"
        "width:100%;font-size:.88rem}th,td{border:1px solid #cbd5e1;padding:.42rem;"
        "text-align:left}th{background:#e2e8f0}section{margin:2rem 0;padding:1rem;"
        "background:white;border:1px solid #cbd5e1;border-radius:.5rem}"
        "code,pre{overflow-wrap:anywhere}pre{white-space:pre-wrap}a{color:#075985}"
        "details{overflow-x:auto}</style>"
        "<h1>Offline network rule and ML candidate</h1>"
        "<p>Selected laboratory episodes. Scores are uncalibrated; this view "
        "contains no scenario labels or operational accuracy estimate.</p>"
        f"<p>Model: <code>{h(findings['model_id'])}</code>; feature version: "
        f"<code>{h(findings['feature_set_version'])}</code>; rule version: "
        f"<code>{h(findings['rule_version'])}</code>.</p>"
        "<table><thead><tr><th>Observation</th><th>Split</th>"
        "<th>Connections</th><th>Ports</th><th>Rule</th><th>ML score · status</th>"
        "<th>Disagree</th></tr></thead><tbody>"
        + "".join(summary) + "</tbody></table>" + "".join(details) + "</html>"
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path,
                        default=ROOT / "demo/network_first_candidate")
    args = parser.parse_args(argv)
    result = build_prototype(ROOT)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for name in ("model", "findings", "evaluation"):
        _write_json(args.output_dir / f"{name}.json", result[name])
    (args.output_dir / "report.html").write_text(
        render_html(result["findings"]), encoding="utf-8"
    )
    print(f"Model: {result['model']['model_id']}")
    for split in ("development_engineering_only", "validation"):
        rows = [row for row in result["findings"]["observations"]
                if row["split"] == split]
        print(f"{split}: {len(rows)} observations, "
              f"{sum(row['disagreement'] for row in rows)} rule/ML disagreements")
    print(f"Output: {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Build the first offline SSH rule + ML + fusion demonstration.

Training uses reviewed controlled-lab development episodes only. The analyst
artifacts contain no scenario labels; evaluation and source mapping are kept
in separate files. No service or live alert destination is started.
"""

import argparse
import hashlib
import html
import json
from pathlib import Path

from evaluate_rules import _register_entries, _review_status
from prototype_contracts import validate_detector_result, validate_event
from ssh_auth_features import load_episode_observation
from ssh_auth_ml import MATCH_THRESHOLD, fit_candidate, score_candidate
from ssh_hybrid import POLICY_VERSION, fuse_ssh_results
from ssh_rule import RULE_ID, detect_ssh_bursts


ROOT = Path(__file__).resolve().parent
FIXTURES = ROOT / "tests" / "fixtures"


def _read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _public_ref(original_ref, source, source_id):
    prefix = f"{source}#L"
    if not original_ref.startswith(prefix):
        raise ValueError(f"evidence reference escapes its source: {original_ref}")
    line = original_ref[len(prefix):]
    if not line.isdecimal() or int(line) < 1:
        raise ValueError(f"invalid source line reference: {original_ref}")
    return f"{source_id}#L{line}"


def _load_registry(root):
    fixtures = root / "tests" / "fixtures"
    manifest = _read_json(fixtures / "episodes_manifest.json")
    labels = _read_json(fixtures / "scenario_labels.json")
    register = _read_json(fixtures / "evaluation_register.json")
    if manifest.get("schema_version") != 1:
        raise ValueError("unsupported episode manifest version")
    entries = _register_entries(register)
    ids = [item["episode_id"] for item in manifest["episodes"]]
    if len(ids) != len(set(ids)) or set(ids) != set(entries):
        raise ValueError("manifest and register must cover the same unique episodes")
    if set(labels) & set(ids) != set(ids):
        raise ValueError("initial scenario labels are incomplete")
    return manifest, labels, entries


def _training_rows(observations, manifest, labels, entries):
    kinds = {item["episode_id"]: item["sample_kind"]
             for item in manifest["episodes"]}
    rows = []
    for observation in observations:
        episode_id = observation["episode_id"]
        entry = entries[episode_id]
        if entry["split"] != "development" or kinds[episode_id] != "controlled_lab":
            continue
        label = labels[episode_id]
        if _review_status(entry, label) != "agreed":
            raise ValueError(f"training episode lacks agreed review: {episode_id}")
        if label not in {"benign", "benign_unusual", "simulated_attack"}:
            raise ValueError(f"unsupported training label: {episode_id}")
        rows.append({
            "episode_id": episode_id,
            "group_id": entry["group_id"],
            "features": observation["feature_values"],
            "target": int(label == "simulated_attack"),
            "source_sha256": observation["source_sha256"],
        })
    if len(rows) != 9:
        raise ValueError(f"frozen first-prototype plan requires 9 training rows, found {len(rows)}")
    return rows


def fit_training_model(root=ROOT):
    """Read and fit only reviewed controlled-lab development episodes."""
    root = Path(root).resolve()
    manifest, labels, entries = _load_registry(root)
    training_items = [
        item for item in manifest["episodes"]
        if entries[item["episode_id"]]["split"] == "development"
        and item["sample_kind"] == "controlled_lab"
    ]
    training_observations = [
        load_episode_observation(item, root=root) for item in training_items
    ]
    training_rows = _training_rows(
        training_observations, manifest, labels, entries
    )
    return fit_candidate(training_rows)


def _detector_result(observation_id, source, source_id, observation, model, rule_version):
    source_events = observation["events"]
    findings = detect_ssh_bursts(source_events)
    if len(findings) > 1:
        raise ValueError("first prototype expects at most one rule finding per episode")
    evidence = [
        _public_ref(ref, source, source_id)
        for finding in findings for ref in finding["evidence_event_ids"]
    ]
    common = {
        "observation_id": observation_id,
        "case_type": "authentication",
        "window_start_utc": observation["feature_window_start_utc"],
        "window_end_utc": observation["feature_window_end_utc"],
    }
    rule = {
        **common,
        "result_id": f"{observation_id}:rule",
        "detector_id": RULE_ID,
        "detector_version": rule_version,
        "status": "matched" if findings else "no_match",
        "score_type": "boolean",
        "score": 1 if findings else 0,
        "evidence_event_ids": evidence,
    }
    candidate_score = score_candidate(model, observation["feature_values"])
    ml = {
        **common,
        "result_id": f"{observation_id}:ml",
        "detector_id": "ssh_auth_logistic_candidate",
        "detector_version": model["model_id"],
        "status": "matched" if candidate_score >= MATCH_THRESHOLD else "no_match",
        "score_type": "candidate_score",
        "score": candidate_score,
        "evidence_event_ids": [
            _public_ref(ref, source, source_id)
            for ref in observation["feature_evidence_ids"]
        ],
    }
    return rule, ml


def build_prototype(root=ROOT):
    """Return deterministic model, analyst, provenance and evaluation data."""
    root = Path(root).resolve()
    manifest, labels, entries = _load_registry(root)
    model = fit_training_model(root)
    included = [
        item for item in manifest["episodes"]
        if entries[item["episode_id"]]["split"] != "held_out_test"
    ]
    observations = [load_episode_observation(item, root=root) for item in included]
    source_hashes = [item["source_sha256"] for item in observations]
    if len(source_hashes) != len(set(source_hashes)):
        raise ValueError("duplicate SSH source bytes across registered episodes")
    rule_version = "sha256:" + hashlib.sha256((root / "ssh_rule.py").read_bytes()).hexdigest()
    analyst_rows = []
    source_map = []
    evaluation_rows = []
    for item, observation in zip(included, observations):
        episode_id = item["episode_id"]
        entry = entries[episode_id]
        source = observation["source"]
        source_id = "SRC-" + observation["source_sha256"][:12].upper()
        observation_id = "OBS-" + observation["source_sha256"][:12].upper()
        event_envelopes = []
        for event in observation["events"]:
            ref = _public_ref(event["raw_ref"], source, source_id)
            envelope = {
                "schema_version": 1,
                "event_id": ref,
                "case_type": "authentication",
                "source_id": source_id,
                "event_time_utc": event["event_time"],
                "ingest_time_utc": None,
                "host": event["host"],
                "user": event["user"],
                "event_type": event["event_type"],
                "raw_ref": ref,
            }
            validate_event(envelope)
            event_envelopes.append(envelope)
        event_ids = {event["event_id"] for event in event_envelopes}
        rule, ml = _detector_result(
            observation_id, source, source_id, observation, model, rule_version
        )
        validate_detector_result(rule, observation_id=observation_id, event_ids=event_ids)
        validate_detector_result(ml, observation_id=observation_id, event_ids=event_ids)
        fusion = fuse_ssh_results(
            observation_id, rule, ml, event_ids=event_ids
        )
        analyst_rows.append({
            "observation_id": observation_id,
            "case_type": "authentication",
            "source_id": source_id,
            "source_sha256": observation["source_sha256"],
            "capture_start_utc": observation["capture_start_utc"],
            "capture_end_utc": observation["capture_end_utc"],
            "observed_history_start_utc": observation["observed_history_start_utc"],
            "host": observation["host"],
            "user": observation["user"],
            "source_line_count": observation["source_line_count"],
            "skipped_raw_refs": [
                _public_ref(ref, source, source_id)
                for ref in observation["skipped_raw_refs"]
            ],
            "events": event_envelopes,
            "features": observation["feature_values"],
            "feature_evidence_ids": [
                _public_ref(ref, source, source_id)
                for ref in observation["feature_evidence_ids"]
            ],
            "rule_result": rule,
            "ml_result": ml,
            "hybrid_result": fusion,
        })
        source_map.append({
            "observation_id": observation_id,
            "source_id": source_id,
            "episode_id": episode_id,
            "source": source,
            "source_sha256": observation["source_sha256"],
            "line_count": observation["source_line_count"],
        })
        label = labels[episode_id]
        evaluation_rows.append({
            "observation_id": observation_id,
            "episode_id": episode_id,
            "group_id": entry["group_id"],
            "split": entry["split"],
            "sample_kind": item["sample_kind"],
            "initial_label": label,
            "review_status": _review_status(entry, label),
            "rule_status": rule["status"],
            "ml_status": ml["status"],
            "hybrid_status": fusion["status"],
            "disagreement": fusion["disagreement"],
        })
    return {
        "model": model,
        "findings": {
            "schema_version": 1,
            "case_type": "authentication",
            "rule_version": rule_version,
            "model_id": model["model_id"],
            "fusion_policy_version": POLICY_VERSION,
            "observations": analyst_rows,
        },
        "source_map": {"schema_version": 1, "sources": source_map},
        "evaluation": {
            "schema_version": 1,
            "purpose": "descriptive selected-case comparison, not an accuracy estimate",
            "training_controlled_lab_count": len(model["training_episode_ids"]),
            "synthetic_stress_count": sum(row["sample_kind"] == "synthetic"
                                          for row in evaluation_rows),
            "validation_count": sum(row["split"] == "validation"
                                    for row in evaluation_rows),
            "held_out_count": 0,
            "limitations": [
                "Repeated actions on one Kali VM do not represent operational traffic.",
                "Scenario intent and authorisation are not visible in SSH telemetry.",
                "The paired N01 validation group has a disclosed pre-commit rule replay deviation.",
                "No held-out test episode exists; model scores are uncalibrated.",
            ],
            "episodes": evaluation_rows,
        },
        "internal_observations": observations,
    }


def render_html(findings, observations):
    """Return a self-contained, label-free analyst view with evidence lines."""
    h = lambda value: html.escape(str(value), quote=True)
    rows = findings["observations"]
    summary = []
    cards = []
    for row, source in zip(rows, observations):
        rule, ml, fusion = row["rule_result"], row["ml_result"], row["hybrid_result"]
        obs_id = row["observation_id"]
        summary.append(
            "<tr>"
            f"<td><a href='#{h(obs_id)}'>{h(obs_id)}</a></td>"
            f"<td>{h(row['user'])}@{h(row['host'])}</td>"
            f"<td>{h(row['features']['failure_count_5m'])}</td>"
            f"<td>{h(rule['status'])}</td>"
            f"<td>{ml['score']:.3f} · {h(ml['status'])}</td>"
            f"<td><span class='priority {h(fusion['priority'])}'>{h(fusion['priority'])}</span></td>"
            f"<td>{h(', '.join(fusion['reason_codes']))}</td>"
            "</tr>"
        )
        lines = []
        for event in row["events"]:
            line_number = int(event["raw_ref"].rsplit("#L", 1)[1])
            raw_line = source["source_lines"][line_number - 1]
            lines.append(
                "<li>"
                f"<code>{h(event['raw_ref'])}</code> "
                f"<time>{h(event['event_time_utc'])}</time> "
                f"<strong>{h(event['event_type'])}</strong>"
                f"<pre>{h(raw_line)}</pre>"
                "</li>"
            )
        cards.append(
            f"<section id='{h(obs_id)}' class='card'>"
            f"<h2>{h(obs_id)} <span class='priority {h(fusion['priority'])}'>{h(fusion['priority'])}</span></h2>"
            f"<p>{h(row['user'])}@{h(row['host'])} · observed {h(row['capture_start_utc'])} to {h(row['capture_end_utc'])}</p>"
            f"<p>Rule: <b>{h(rule['status'])}</b> · ML: <b>{h(ml['status'])}</b> "
            f"(candidate score {ml['score']:.3f}, threshold {MATCH_THRESHOLD:.1f}) · "
            f"Fusion: <b>{h(fusion['status'])}</b></p>"
            f"<p>Reasons: {h(', '.join(fusion['reason_codes']))}; disagreement: {h(fusion['disagreement'])}</p>"
            f"<p>Rule version: <code>{h(rule['detector_version'])}</code><br>"
            f"Model version: <code>{h(ml['detector_version'])}</code><br>"
            f"Policy version: <code>{h(fusion['policy_version'])}</code></p>"
            f"<p>Finding evidence: {h(', '.join(fusion['evidence_event_ids']) or 'none')}</p>"
            f"<p>Parsed {len(row['events'])} of {row['source_line_count']} source lines. "
            f"Ingest time unavailable in this offline sample.</p>"
            f"<ol>{''.join(lines)}</ol>"
            "</section>"
        )
    return """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SSH hybrid prototype — analyst view</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;margin:0;background:#f4f7fa;color:#17283b}
header{background:#122b45;color:white;padding:1.5rem max(1rem,calc((100% - 1100px)/2))}
main{max-width:1100px;margin:auto;padding:1rem}table{border-collapse:collapse;width:100%;background:white}
th,td{padding:.65rem;border-bottom:1px solid #dce4ec;text-align:left;vertical-align:top}th{background:#e7eef5}
.table-wrap{overflow-x:auto}.card{background:white;border:1px solid #dce4ec;border-radius:10px;padding:1rem 1.25rem;margin:1.2rem 0}
.priority{display:inline-block;padding:.1rem .45rem;border-radius:4px;background:#dce4ec;color:#17283b}
.priority.high{background:#ffd5d5;color:#8b1e1e}.priority.medium{background:#ffe9b3;color:#765000}
.priority.unknown{background:#e4dcff;color:#51329c}pre{overflow-x:auto;background:#f5f7f9;padding:.6rem;white-space:pre-wrap}
code{overflow-wrap:anywhere}li{margin:.8rem 0}a{color:#075b9a}small{color:#52677c}
</style></head><body>
<header><h1>SSH hybrid prototype</h1><p>Offline analyst view · rule, ML candidate and fusion</p></header>
<main><p>This selected lab demonstration is not an operational accuracy estimate. The ML score is uncalibrated and is not an attack probability. Scenario labels are stored separately.</p>
<h2>Observations</h2><div class="table-wrap"><table><thead><tr><th>ID</th><th>Entity</th><th>Failures</th><th>Rule</th><th>ML</th><th>Priority</th><th>Reason</th></tr></thead><tbody>""" + "".join(summary) + """</tbody></table></div>
<h2>Evidence and detector versions</h2>""" + "".join(cards) + """</main></body></html>\n"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=ROOT / "demo" / "ssh_first_prototype")
    parser.add_argument("--train-only", action="store_true",
                        help="fit only development episodes and write model.json")
    args = parser.parse_args(argv)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if args.train_only:
        model = fit_training_model(ROOT)
        _write_json(output / "model.json", model)
        print(f"Model {model['model_id']}: {len(model['training_episode_ids'])} development episodes")
        print(f"Training artifact: {output / 'model.json'}")
        return 0
    result = build_prototype(ROOT)
    _write_json(output / "model.json", result["model"])
    _write_json(output / "findings.json", result["findings"])
    _write_json(output / "source_map.json", result["source_map"])
    _write_json(output / "evaluation.json", result["evaluation"])
    (output / "report.html").write_text(
        render_html(result["findings"], result["internal_observations"]),
        encoding="utf-8",
    )
    observations = result["findings"]["observations"]
    print(f"Model {result['model']['model_id']}: {len(result['model']['training_episode_ids'])} training episodes")
    print(f"Scored {len(observations)} observations; {sum(row['hybrid_result']['status'] == 'finding' for row in observations)} review findings")
    print(f"Analyst view: {output / 'report.html'}")
    print(f"Separate descriptive evaluation: {output / 'evaluation.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

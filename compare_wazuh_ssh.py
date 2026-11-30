"""Render a separate SSH evaluation view of Python and Wazuh outputs.

Wazuh logtest emits per-line alerts. This report does not turn those alerts
into an episode-level attack decision or feed them into the hybrid detector.
"""

import argparse
import html
import json
from pathlib import Path

from capture_wazuh_ssh import _source_bytes


ROOT = Path(__file__).resolve().parent
BASE = ROOT / "demo/wazuh_ssh_baseline"
BRUTE_FORCE_RULE_IDS = {"5712", "5720"}


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _index(rows, key):
    result = {row[key]: row for row in rows}
    if len(result) != len(rows):
        raise ValueError(f"duplicate {key}")
    return result


def build_comparison(root=ROOT, snapshot_path=None):
    root = Path(root).resolve()
    snapshot_path = Path(snapshot_path) if snapshot_path else root / "demo/wazuh_ssh_baseline/logtest_snapshot.json"
    snapshot = _read(snapshot_path)
    source_map = _read(root / "demo/ssh_first_prototype/source_map.json")
    findings = _read(root / "demo/ssh_first_prototype/findings.json")
    evaluation = _read(root / "demo/ssh_first_prototype/evaluation.json")
    if snapshot["schema_version"] != 1 or source_map["schema_version"] != 1:
        raise ValueError("unsupported snapshot or source map schema")
    sources = _index(source_map["sources"], "observation_id")
    wazuh = _index(snapshot["observations"], "observation_id")
    python = _index(findings["observations"], "observation_id")
    labels = _index(evaluation["episodes"], "observation_id")
    if not (set(sources) == set(wazuh) == set(python) == set(labels)):
        raise ValueError("comparison sources do not cover the same episodes")
    rows = []
    for source in source_map["sources"]:
        obs_id = source["observation_id"]
        wazuh_row, python_row, label_row = wazuh[obs_id], python[obs_id], labels[obs_id]
        expected = ("source_id", "source_sha256", "line_count")
        if any(wazuh_row[key] != source[key] for key in expected):
            raise ValueError(f"Wazuh provenance differs: {obs_id}")
        if (python_row["source_sha256"] != source["source_sha256"] or
                python_row["source_id"] != source["source_id"]):
            raise ValueError(f"Python provenance differs: {obs_id}")
        _, source_lines = _source_bytes(root, source)
        records = wazuh_row["records"]
        if len(records) != len(source_lines):
            raise ValueError(f"Wazuh line count differs: {obs_id}")
        for number, record in enumerate(records, 1):
            if record["raw_ref"] != f"{source['source_id']}#L{number}":
                raise ValueError(f"Wazuh line reference differs: {obs_id}#L{number}")
            if not isinstance(record["alert_generated"], bool):
                raise ValueError(f"invalid Wazuh alert flag: {obs_id}#L{number}")
        if label_row["episode_id"] != source["episode_id"]:
            raise ValueError(f"label episode differs: {obs_id}")
        label = label_row["initial_label"]
        if label not in {"benign", "benign_unusual", "simulated_attack"}:
            raise ValueError(f"unsupported label: {obs_id}")
        if label_row["review_status"] != "agreed":
            raise ValueError(f"episode lacks agreed second review: {obs_id}")
        rule = python_row["rule_result"]
        if rule["status"] not in {"matched", "no_match"}:
            raise ValueError(f"unsupported Python rule status: {obs_id}")
        source_refs = {record["raw_ref"] for record in records}
        evidence = rule["evidence_event_ids"]
        if not set(evidence).issubset(source_refs):
            raise ValueError(f"Python evidence not in source: {obs_id}")
        python_positive = rule["status"] == "matched"
        target_positive = label == "simulated_attack"
        error = "false_alarm" if python_positive and not target_positive else (
            "miss" if target_positive and not python_positive else "none"
        )
        rows.append({
            "observation_id": obs_id,
            "episode_id": source["episode_id"],
            "source": source["source"],
            "source_id": source["source_id"],
            "source_sha256": source["source_sha256"],
            "line_count": source["line_count"],
            "group_id": label_row["group_id"],
            "split": label_row["split"],
            "sample_kind": label_row["sample_kind"],
            "reviewed_label": label,
            "python_rule_status": rule["status"],
            "python_rule_version": rule["detector_version"],
            "python_evidence_refs": evidence,
            "python_error": error,
            "wazuh_alert_count": sum(record["alert_generated"] for record in records),
            "wazuh_high_level_count": sum(record["alert_generated"] and record["rule_level"] is not None and record["rule_level"] >= 10 for record in records),
            "wazuh_brute_force_rule_refs": [record["raw_ref"] for record in records if record["rule_id"] in BRUTE_FORCE_RULE_IDS],
            "wazuh_rule_ids_in_line_order": [record["rule_id"] for record in records],
            "wazuh_records": records,
        })
    return {
        "schema_version": 1,
        "purpose": "descriptive selected-case comparison, not an operational accuracy estimate",
        "wazuh_version": snapshot["wazuh_version"],
        "wazuh_method": snapshot["method"],
        "wazuh_brute_force_rule_ids": sorted(BRUTE_FORCE_RULE_IDS),
        "wazuh_episode_decision": "undefined; default logtest alerts are per source line",
        "episodes": rows,
    }


def render_html(comparison, root=ROOT):
    h = lambda value: html.escape(str(value), quote=True)
    rows, cards = [], []
    for episode in comparison["episodes"]:
        obs = episode["observation_id"]
        _, lines = _source_bytes(Path(root).resolve(), episode)
        rule_ids = ", ".join(rule_id or "—" for rule_id in episode["wazuh_rule_ids_in_line_order"])
        rows.append(
            f'<tr><td><a href="#case-{h(obs)}">{h(episode["episode_id"])}</a></td>'
            f'<td>{h(episode["split"])}</td><td>{h(episode["reviewed_label"])}</td>'
            f'<td>{h(episode["python_rule_status"])}</td><td>{h(episode["python_error"])}</td>'
            f'<td>{episode["wazuh_alert_count"]}</td><td>{episode["wazuh_high_level_count"]}</td>'
            f'<td>{len(episode["wazuh_brute_force_rule_refs"])}</td></tr>'
        )
        lines_html = []
        for number, (line, record) in enumerate(zip(lines, episode["wazuh_records"]), 1):
            ref = record["raw_ref"]
            python_evidence = " · Python rule evidence" if ref in episode["python_evidence_refs"] else ""
            wazuh_result = (f"rule {record['rule_id']} (level {record['rule_level']}): {record['rule_description']}"
                            if record["rule_id"] is not None else "no Wazuh rule")
            lines_html.append(
                f'<li id="event-{h(obs)}-{number}"><code>{h(ref)}</code>{h(python_evidence)}'
                f'<pre>{h(line)}</pre><small>Wazuh decoder: {h(record["decoder"] or "none")}; '
                f'{h(wazuh_result)}; alert: {"yes" if record["alert_generated"] else "no"}</small></li>'
            )
        evidence_links = " ".join(
            f'<a href="#event-{h(obs)}-{int(ref.rsplit("#L", 1)[1])}">{h(ref)}</a>'
            for ref in episode["python_evidence_refs"]
        ) or "none"
        cards.append(
            f'<section class="card" id="case-{h(obs)}"><h3>{h(episode["episode_id"])}</h3>'
            f'<p>Group: {h(episode["group_id"])} · split: {h(episode["split"])} · '
            f'reviewed label: <b>{h(episode["reviewed_label"])}</b></p>'
            f'<p>Python rule: <b>{h(episode["python_rule_status"])}</b> · '
            f'classification against label: <b>{h(episode["python_error"])}</b> · '
            f'version: <code>{h(episode["python_rule_version"])}</code></p>'
            f'<p>Python finding evidence: {evidence_links}</p>'
            f'<p>Wazuh rule IDs by source line: <code>{h(rule_ids)}</code>. '
            f'Raw source: <code>{h(episode["source"])}</code>; SHA-256: '
            f'<code>{h(episode["source_sha256"])}</code>.</p>'
            f'<ol>{"".join(lines_html)}</ol></section>'
        )
    errors = [row for row in comparison["episodes"] if row["python_error"] != "none"]
    error_list = "".join(
        f'<li><a href="#case-{h(row["observation_id"])}">{h(row["episode_id"])}</a>: '
        f'{h(row["python_error"])} ({h(row["reviewed_label"])})</li>' for row in errors
    ) or "<li>None in this selected set.</li>"
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SSH Wazuh baseline comparison</title><style>
body{font:16px/1.5 system-ui,sans-serif;margin:0;background:#f4f7fa;color:#17283b}
header{background:#122b45;color:white;padding:1.5rem max(1rem,calc((100% - 1200px)/2))}
main{max-width:1200px;margin:auto;padding:1rem}.table-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;background:white}th,td{padding:.6rem;border-bottom:1px solid #dce4ec;text-align:left;vertical-align:top}
th{background:#e7eef5}.card{background:white;border:1px solid #dce4ec;border-radius:10px;padding:1rem 1.25rem;margin:1.2rem 0}
pre{overflow-x:auto;background:#f5f7f9;padding:.6rem;white-space:pre-wrap}code{overflow-wrap:anywhere}
li{margin:.7rem 0}a{color:#075b9a}small{color:#52677c}
</style></head><body><header><h1>SSH: Wazuh baseline versus Python rule</h1>
<p>Separate evaluation view · source-line evidence · reviewed scenario labels · Wazuh """ + h(comparison["wazuh_version"]) + """</p></header><main>
<p>Selected controlled and synthetic episodes; no held-out test set. This is not an operational accuracy estimate.
Wazuh logtest reports alerts for individual log lines. Its alert count is not an episode-level attack decision and is not the same as the Python rule's three-failures-then-success condition.</p>
<p>Python false alarms and misses below use the independently reviewed scenario label. Wazuh high-level alerts (level ≥10) and native SSH brute-force rules 5712/5720 are descriptive counts only; no Wazuh false-alarm or miss rate is inferred.</p>
<h2>Episode comparison</h2><div class="table-wrap"><table><thead><tr><th>Episode</th><th>Split</th><th>Reviewed label</th><th>Python rule</th><th>Python error</th><th>Wazuh alerts</th><th>Wazuh level ≥10</th><th>Wazuh 5712/5720</th></tr></thead><tbody>""" + "".join(rows) + """</tbody></table></div>
<h2>Python false alarms and misses</h2><ul>""" + error_list + """</ul>
<h2>Source-line results</h2>""" + "".join(cards) + """</main></body></html>\n"""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path)
    parser.add_argument("--output-dir", type=Path, default=BASE)
    args = parser.parse_args(argv)
    result = build_comparison(ROOT, args.snapshot)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "comparison.json").write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    (args.output_dir / "report.html").write_text(render_html(result), encoding="utf-8")
    errors = [row for row in result["episodes"] if row["python_error"] != "none"]
    print(f"Compared {len(result['episodes'])} episodes; Python false alarms: {sum(row['python_error'] == 'false_alarm' for row in errors)}, misses: {sum(row['python_error'] == 'miss' for row in errors)}")
    print(f"Report: {args.output_dir / 'report.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

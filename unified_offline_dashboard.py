"""Build one read-only, label-free offline view of SSH and network evidence."""

import argparse
import hashlib
import html
import json
from pathlib import Path

from prototype_contracts import (validate_detector_result, validate_event,
                                 validate_fusion_result)


ROOT = Path(__file__).resolve().parent


def _read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _source_lines(root, relative_path, expected_sha256):
    source = (root / relative_path).resolve()
    fixtures = (root / "tests/fixtures").resolve()
    if not source.is_relative_to(fixtures) or not source.is_file():
        raise ValueError("dashboard source is outside committed fixtures")
    raw = source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"dashboard source hash changed: {relative_path}")
    return raw.decode("utf-8").splitlines()


def _raw_line(event, source_id, lines):
    prefix = f"{source_id}#L"
    ref = event["raw_ref"]
    if not ref.startswith(prefix) or not ref[len(prefix):].isdecimal():
        raise ValueError(f"invalid dashboard source reference: {ref}")
    index = int(ref[len(prefix):]) - 1
    if not 0 <= index < len(lines):
        raise ValueError(f"dashboard source line does not exist: {ref}")
    return lines[index]


def _check_results(row, case_type, rule_version, model_id):
    observation_id = row["observation_id"]
    events = row["events"]
    event_ids = [event["event_id"] for event in events]
    if len(set(event_ids)) != len(event_ids):
        raise ValueError("duplicate event in dashboard observation")
    for event in events:
        validate_event(event)
        if event["case_type"] != case_type or event["source_id"] != row["source_id"]:
            raise ValueError("dashboard event belongs to another source or case")
    for field, version in (("rule_result", rule_version), ("ml_result", model_id)):
        result = row[field]
        validate_detector_result(result, observation_id=observation_id,
                                 event_ids=event_ids, case_type=case_type)
        if result["detector_version"] != version:
            raise ValueError("dashboard detector version differs from snapshot")


def build_dashboard(root=ROOT):
    """Read committed detector snapshots and source lines, never evaluation labels."""
    root = Path(root).resolve()
    ssh = _read_json(root / "demo/ssh_first_prototype/findings.json")
    source_map = _read_json(root / "demo/ssh_first_prototype/source_map.json")
    network = _read_json(root / "demo/network_first_candidate/findings.json")
    if (ssh["case_type"], network["case_type"]) != ("authentication", "network"):
        raise ValueError("dashboard case snapshots changed")
    sources = {item["observation_id"]: item for item in source_map["sources"]}
    if len(sources) != len(source_map["sources"]):
        raise ValueError("duplicate SSH source mapping")
    ssh_ids = {row["observation_id"] for row in ssh["observations"]}
    if set(sources) != ssh_ids or len(ssh_ids) != len(ssh["observations"]):
        raise ValueError("SSH source mapping is incomplete")
    rows = []
    for row in ssh["observations"]:
        observation_id = row["observation_id"]
        source = sources[observation_id]
        if (source["source_id"] != row["source_id"] or
                source["source_sha256"] != row["source_sha256"]):
            raise ValueError("SSH source mapping differs from finding")
        lines = _source_lines(root, source["source"], row["source_sha256"])
        if len(lines) != source["line_count"] or len(lines) != row["source_line_count"]:
            raise ValueError("SSH source line count differs from finding")
        _check_results(row, "authentication", ssh["rule_version"], ssh["model_id"])
        validate_fusion_result(row["hybrid_result"], observation_id=observation_id,
                               event_ids=[event["event_id"] for event in row["events"]])
        if row["hybrid_result"]["policy_version"] != ssh["fusion_policy_version"]:
            raise ValueError("SSH policy version differs from snapshot")
        events = []
        for event in row["events"]:
            events.append({"event": event,
                           "raw_line": _raw_line(event, row["source_id"], lines)})
        rows.append({
            "observation_id": observation_id, "case_type": "authentication",
            "source_id": row["source_id"], "source_sha256": row["source_sha256"],
            "observed_start_utc": row["capture_start_utc"],
            "observed_end_utc": row["capture_end_utc"],
            "entity": f"{row['user']}@{row['host']}",
            "activity": f"{row['features']['failure_count_5m']} password failures / 5 min",
            "rule_result": row["rule_result"], "ml_result": row["ml_result"],
            "hybrid_result": row["hybrid_result"],
            "disagreement": row["hybrid_result"]["disagreement"],
            "events": events,
        })
    network_ids = [row["observation_id"] for row in network["observations"]]
    if len(set(network_ids)) != len(network_ids) or ssh_ids.intersection(network_ids):
        raise ValueError("duplicate dashboard observation ID")
    for row in network["observations"]:
        _check_results(row, "network", network["rule_version"], network["model_id"])
        lines = _source_lines(root, row["source"], row["source_sha256"])
        events = []
        for event in row["events"]:
            raw_line = _raw_line(event, row["source_id"], lines)
            if json.loads(raw_line)["uid"] != event["network"]["zeek_uid"]:
                raise ValueError("network source UID differs from event")
            events.append({"event": event, "raw_line": raw_line})
        rows.append({
            "observation_id": row["observation_id"], "case_type": "network",
            "source_id": row["source_id"], "source_sha256": row["source_sha256"],
            "observed_start_utc": row["window_start_utc"],
            "observed_end_utc": row["window_end_utc"],
            "entity": "network endpoints in evidence",
            "activity": (f"{row['features']['connection_count']} connections, "
                         f"{row['features']['distinct_destination_port_count']} destination ports"),
            "rule_result": row["rule_result"], "ml_result": row["ml_result"],
            "hybrid_result": None, "disagreement": row["disagreement"],
            "events": events,
        })
    return rows


def render_html(rows):
    """Render a self-contained view with case filters and source-line anchors."""
    h = lambda value: html.escape(str(value), quote=True)
    summaries = []
    cards = []
    for row in rows:
        case = row["case_type"]
        observation_id = row["observation_id"]
        rule, ml, fusion = (row["rule_result"], row["ml_result"],
                            row["hybrid_result"])
        finding = fusion["status"] if fusion else "not defined for network"
        score_short = f'{ml["score"]:.3f}' if ml["score"] is not None else "—"
        score_full = f'{ml["score"]:.6f}' if ml["score"] is not None else "unavailable"
        search = " ".join((observation_id, row["entity"], row["source_id"]))
        attributes = (f'data-case="{h(case)}" data-rule="{h(rule["status"])}" '
                      f'data-ml="{h(ml["status"])}" '
                      f'data-disagreement="{str(row["disagreement"]).lower()}" '
                      f'data-finding="{h(finding)}" data-search="{h(search.lower())}"')
        summaries.append(
            f'<tr {attributes}><td><a href="#case-{h(observation_id)}">{h(observation_id)}</a></td>'
            f'<td>{"SSH" if case == "authentication" else "Network"}</td>'
            f'<td>{h(row["activity"])}</td><td>{h(rule["status"])}</td>'
            f'<td>{h(ml["status"])} · {h(score_short)}</td>'
            f'<td>{h(finding)}</td><td>{"yes" if row["disagreement"] else "no"}</td></tr>'
        )
        evidence = set(rule["evidence_event_ids"])
        if fusion:
            evidence.update(fusion["evidence_event_ids"])
        refs = " ".join(
            f'<a href="#event-{h(observation_id)}-{h(ref)}">{h(ref)}</a>'
            for ref in sorted(evidence)
        ) or "none"
        source_rows = []
        for item in row["events"]:
            event = item["event"]
            if case == "authentication":
                detail = event["event_type"]
            else:
                net = event["network"]
                detail = (f'{net["orig_ip"]}:{net["orig_port"]} → '
                          f'{net["resp_ip"]}:{net["resp_port"]} · {net["conn_state"]}')
            source_rows.append(
                f'<li id="event-{h(observation_id)}-{h(event["event_id"])}">'
                f'<code>{h(event["event_id"])}</code> · '
                f'<time>{h(event["event_time_utc"])}</time> · {h(detail)}'
                f'<pre>{h(item["raw_line"])}</pre></li>'
            )
        policy = (
            f'<p>SSH fusion: <b>{h(fusion["status"])}</b> · '
            f'priority {h(fusion["priority"])} · policy <code>{h(fusion["policy_version"])}</code>'
            f'<br>Reasons: {h(", ".join(fusion["reason_codes"]))}</p>'
            if fusion else '<p>Network fusion: not defined. Rule and ML remain separate.</p>'
        )
        cards.append(
            f'<article id="case-{h(observation_id)}" {attributes}>'
            f'<h3>{h(observation_id)} · {"SSH" if case == "authentication" else "Network"}</h3>'
            f'<p>{h(row["entity"])} · {h(row["activity"])}<br>'
            f'Observed {h(row["observed_start_utc"])} to {h(row["observed_end_utc"])} UTC</p>'
            f'<p>Rule: <b>{h(rule["status"])}</b> · <code>{h(rule["detector_id"])}</code> '
            f'<code>{h(rule["detector_version"])}</code><br>'
            f'ML: <b>{h(ml["status"])}</b> · candidate score '
            f'{h(score_full)} · '
            f'<code>{h(ml["detector_id"])}</code> <code>{h(ml["detector_version"])}</code></p>'
            + policy +
            f'<p>Detector disagreement: {"yes" if row["disagreement"] else "no"}. '
            f'Evidence: {refs}</p>'
            f'<p>Source ID <code>{h(row["source_id"])}</code> · SHA-256 '
            f'<code>{h(row["source_sha256"])}</code></p>'
            f'<details><summary>Source events ({len(source_rows)})</summary>'
            f'<ol>{"".join(source_rows)}</ol></details></article>'
        )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Offline SOC evidence dashboard</title>'
        '<style>body{font:15px/1.5 system-ui,sans-serif;margin:0;background:#f5f7fa;color:#17283b}'
        'header{background:#102c46;color:white;padding:1.5rem max(1rem,calc((100% - 1200px)/2))}'
        'main{max-width:1200px;margin:auto;padding:1rem}a{color:#075b9a}header a{color:#bde4ff}'
        '.controls{display:flex;gap:.8rem;flex-wrap:wrap;margin:1rem 0}label{display:grid;gap:.2rem}'
        'select,input{font:inherit;padding:.4rem}.table-wrap{overflow:auto;background:white}'
        'table{border-collapse:collapse;width:100%;min-width:820px}th,td{border-bottom:1px solid #dce4ec;'
        'padding:.55rem;text-align:left;vertical-align:top}th{background:#e7eef5}'
        'article{background:white;border:1px solid #dce4ec;border-radius:8px;padding:1rem;margin:1rem 0}'
        'code,pre{overflow-wrap:anywhere}pre{white-space:pre-wrap;background:#f4f6f8;padding:.5rem}'
        'li{margin:.9rem 0;scroll-margin-top:1rem}li:target{background:#fff3c2}'
        '[hidden]{display:none!important}.note{background:#e7eef5;padding:.7rem 1rem}</style></head><body>'
        '<header><h1>Offline SOC evidence dashboard</h1>'
        '<p>SSH authentication and network episodes · read-only selected lab replay</p></header>'
        '<main><p class="note">Rule and ML outputs are shown separately. SSH has an OR fusion policy; '
        'network fusion is not defined. Candidate scores are uncalibrated, not attack probabilities. '
        'Scenario labels are excluded. This view is not an operational accuracy estimate.</p>'
        f'<p id="count">{len(rows)} observations</p>'
        '<div class="controls"><label>Case<select id="case-filter"><option value="all">All</option>'
        '<option value="authentication">SSH</option><option value="network">Network</option></select></label>'
        '<label>Result<select id="result-filter"><option value="all">All</option>'
        '<option value="rule">Rule matched</option><option value="ml">ML matched</option>'
        '<option value="disagreement">Disagreement</option>'
        '<option value="finding">SSH finding</option></select></label>'
        '<label>Search ID / entity / source<input id="search" type="search"></label></div>'
        '<div class="table-wrap"><table><thead><tr><th>Observation</th><th>Case</th>'
        '<th>Activity</th><th>Rule</th><th>ML score and status</th><th>Fusion</th>'
        '<th>Disagree</th></tr></thead><tbody>' + ''.join(summaries) +
        '</tbody></table></div><h2>Evidence and versions</h2>' + ''.join(cards) +
        '<script>const c=document.querySelector("#case-filter"),r=document.querySelector("#result-filter"),'
        'q=document.querySelector("#search");function update(){const term=q.value.trim().toLowerCase();'
        'let count=0;document.querySelectorAll("[data-case]").forEach(el=>{const okCase=c.value==="all"||'
        'el.dataset.case===c.value;const okResult=r.value==="all"||'
        '(r.value==="rule"&&el.dataset.rule==="matched")||'
        '(r.value==="ml"&&el.dataset.ml==="matched")||'
        '(r.value==="disagreement"&&el.dataset.disagreement==="true")||'
        '(r.value==="finding"&&el.dataset.finding==="finding");'
        'el.hidden=!(okCase&&okResult&&el.dataset.search.includes(term));'
        'if(el.tagName==="TR"&&!el.hidden)count++});document.querySelector("#count").textContent='
        'count+" observations shown"}for(const el of [c,r,q])el.addEventListener("input",update);'
        'update()</script></main></body></html>\n'
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "demo/unified_offline_dashboard/report.html")
    args = parser.parse_args(argv)
    rows = build_dashboard(ROOT)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render_html(rows), encoding="utf-8")
    print(f"Rendered {len(rows)} observations: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Render the frozen ten-case challenge as a label-free, read-only HTML page."""

import argparse
import hashlib
import html
import json
import math
from pathlib import Path

from network_source import load_network_observations
from prototype_contracts import validate_detector_result, validate_fusion_result
from ssh_auth_features import load_episode_observation
from ssh_auth_features_ordered import load_episode_observation as load_ordered_observation
from unified_offline_dashboard import ROOT, _source_lines


FINDINGS = "demo/v2_challenge_2026-12-01/findings.json"
SSH_MANIFEST = "tests/fixtures/ssh_holdout_2026-12-01_run01_episodes.json"
NETWORK_MANIFEST = "tests/fixtures/network_holdout_2026-12-01_run01_episodes.json"
SCHEDULE = "plans/approved_network_activity_2026-12-01.json"
CASE_IDS = ("S2-A", "S2-B", "S2-C", "S2-D", "S2-E",
            "N2-A", "N2-B", "N2-C", "N2-D", "N2-E")


def _json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _line_number(ref, source_id, count):
    prefix = f"{source_id}#L"
    if not isinstance(ref, str) or not ref.startswith(prefix):
        raise ValueError(f"source evidence has an unexpected prefix: {ref}")
    suffix = ref[len(prefix):]
    if not suffix.isdecimal() or not 1 <= int(suffix) <= count:
        raise ValueError(f"source evidence line does not exist: {ref}")
    return int(suffix)


def _public_ssh_event_ids(observation, row):
    source = observation["source"]
    result = []
    for event in observation["events"]:
        prefix = f"{source}#L"
        ref = event["raw_ref"]
        if not ref.startswith(prefix):
            raise ValueError("SSH parser reference differs from source")
        number = _line_number(f"{row['source_id']}#L{ref[len(prefix):]}",
                              row["source_id"], observation["source_line_count"])
        result.append(f"{row['source_id']}#L{number}")
    return result


def _check_result(result, row, event_ids, case_type):
    validate_detector_result(result, observation_id=row["observation_id"],
                             event_ids=event_ids, case_type=case_type)


def build_view(root=ROOT):
    """Verify frozen sources and evidence without opening reviewer labels."""
    root = Path(root).resolve()
    snapshot = _json(root / FINDINGS)
    cases = snapshot["cases"]
    if (snapshot["schema_version"] != 1
            or [row["case_id"] for row in cases] != list(CASE_IDS)):
        raise ValueError("challenge snapshot case coverage differs from plan")
    schedule_path = root / SCHEDULE
    if hashlib.sha256(schedule_path.read_bytes()).hexdigest() != snapshot["approval_schedule_sha256"]:
        raise ValueError("challenge approval schedule hash changed")
    schedule = _json(schedule_path)
    approval_refs = {item["source_ref"] for item in schedule["approvals"]}
    ssh_manifest = _json(root / SSH_MANIFEST)
    ssh_episodes = {item["episode_id"]: item for item in ssh_manifest["episodes"]}
    if (ssh_manifest["group_id"] != "ssh-holdout-20261201-run01"
            or list(ssh_episodes) != list(CASE_IDS[:5])):
        raise ValueError("SSH source manifest differs from challenge")
    network = load_network_observations(root / NETWORK_MANIFEST, root=root)
    network_episodes = {item["observation_id"]: item for item in network["observations"]}
    if (network["group_id"] != "network-holdout-20261201-run01"
            or list(network_episodes) != list(CASE_IDS[5:])
            or network["skipped_raw_refs"] or network["unassigned_event_ids"]):
        raise ValueError("network source manifest differs from challenge")

    view = []
    for row in cases:
        case_id = row["case_id"]
        is_ssh = row["modality"] == "ssh"
        if row["modality"] not in {"ssh", "network"} or is_ssh != case_id.startswith("S2-"):
            raise ValueError("challenge modality differs from case ID")
        lines = _source_lines(root, row["source"], row["source_sha256"])
        source_id = row["source_id"]
        if is_ssh:
            episode = ssh_episodes[case_id]
            original = load_episode_observation(episode, root=root)
            ordered = load_ordered_observation(episode, root=root)
            if (row["source"] != episode["source"]
                    or row["source_sha256"] != episode["source_sha256"]
                    or original["source_sha256"] != row["source_sha256"]
                    or ordered["source_sha256"] != row["source_sha256"]
                    or row["features"] != original["feature_values"]
                    or row["ordered_features"] != ordered["feature_values"]
                    or row["event_count"] != len(original["events"])
                    or source_id != "SRC-" + row["source_sha256"][:12].upper()
                    or row["observation_id"] != "OBS-" + row["source_sha256"][:12].upper()):
                raise ValueError(f"SSH snapshot differs from source: {case_id}")
            event_ids = _public_ssh_event_ids(original, row)
            if event_ids != _public_ssh_event_ids(ordered, row):
                raise ValueError(f"SSH source events differ across versions: {case_id}")
            for name in ("rule", "ml", "v2_rule", "v2_ml"):
                _check_result(row[name], row, event_ids, "authentication")
            for fusion_name, rule_name, ml_name in (("hybrid", "rule", "ml"),
                                                     ("v2_hybrid", "v2_rule", "v2_ml")):
                fusion = row[fusion_name]
                validate_fusion_result(fusion, observation_id=row["observation_id"],
                                       event_ids=event_ids)
                if (fusion["rule_result_id"] != row[rule_name]["result_id"]
                        or fusion["ml_result_id"] != row[ml_name]["result_id"]):
                    raise ValueError(f"SSH fusion references differ: {case_id}")
            source_rows = [(number, line) for number, line in enumerate(lines, 1)]
            results = ("rule", "ml", "hybrid", "v2_rule", "v2_ml", "v2_hybrid")
        else:
            observation = network_episodes[case_id]
            events = observation["events"]
            if (row["source"] != network["source"]
                    or row["source_sha256"] != network["source_sha256"]
                    or source_id != network["source_id"]
                    or row["observation_id"] != case_id
                    or row["event_count"] != len(events)):
                raise ValueError(f"network snapshot differs from source: {case_id}")
            event_ids = [event["event_id"] for event in events]
            _check_result(row["rule"], row, event_ids, "network")
            ml = row["ml"]
            if (set(ml) != {"status", "score", "score_type", "evidence_event_ids", "model_id"}
                    or ml["status"] not in {"matched", "no_match"}
                    or ml["score_type"] != "candidate_score"
                    or not isinstance(ml["score"], (int, float))
                    or isinstance(ml["score"], bool)
                    or not math.isfinite(ml["score"])
                    or not 0 <= ml["score"] <= 1
                    or ml["model_id"] != snapshot["network_model_id"]
                    or not isinstance(ml["evidence_event_ids"], list)
                    or len(ml["evidence_event_ids"]) != len(set(ml["evidence_event_ids"]))
                    or not set(ml["evidence_event_ids"]) <= set(event_ids)):
                raise ValueError(f"network ML snapshot differs from source: {case_id}")
            context = row["context"]
            if (context["observation_id"] != case_id
                    or context["rule_result_id"] != row["rule"]["result_id"]
                    or context["ml_result_id"] != f"{case_id}:network-ml"
                    or context["context_ref"] != row["matching_approval_ref"]
                    or (context["context_ref"] is not None
                        and context["context_ref"] not in approval_refs)
                    or not set(context["evidence_event_ids"]) <= set(event_ids)):
                raise ValueError(f"network context references differ: {case_id}")
            source_rows = []
            for event in events:
                number = _line_number(event["raw_ref"], source_id, len(lines))
                if json.loads(lines[number - 1])["uid"] != event["network"]["zeek_uid"]:
                    raise ValueError(f"network Zeek UID differs: {case_id} L{number}")
                source_rows.append((number, lines[number - 1]))
            results = ("rule", "ml", "context")

        visible_refs = {f"{source_id}#L{number}" for number, _ in source_rows}
        for name in results:
            for ref in row[name]["evidence_event_ids"]:
                _line_number(ref, source_id, len(lines))
                if ref not in visible_refs:
                    raise ValueError(f"detector evidence escapes case: {case_id} {ref}")
        view.append({**row, "source_rows": source_rows})
    return snapshot, view


def render_html(snapshot, rows):
    """Build a self-contained page with case filters and verified line anchors."""
    h = lambda value: html.escape(str(value), quote=True)

    def badge(value):
        value = str(value)
        tone = ("review" if value in {"matched", "finding", "needs_review"}
                else "planned" if value == "expected_authorized_activity"
                else "quiet")
        return f'<span class="badge {tone}">{h(value.replace("_", " "))}</span>'

    def evidence(row, result):
        refs = result["evidence_event_ids"]
        if not refs:
            return '<span class="muted">none</span>'
        links = []
        for ref in refs:
            number = _line_number(ref, row["source_id"],
                                  max(number for number, _ in row["source_rows"]))
            links.append(f'<a href="#line-{h(row["case_id"])}-{number}">L{number}</a>')
        return " ".join(links)

    summary, cards = [], []
    for row in rows:
        case_id, is_ssh = row["case_id"], row["modality"] == "ssh"
        if is_ssh:
            outcome = row["v2_hybrid"]["status"]
            activity = (f'{row["ordered_features"]["failure_count_5m"]} '
                        'preceding password failures / 5 min')
            status_cells = [badge(row["rule"]["status"]), badge(row["ml"]["status"]),
                            badge(row["hybrid"]["status"]), badge(row["v2_rule"]["status"]),
                            badge(row["v2_ml"]["status"]), badge(row["v2_hybrid"]["status"])]
        else:
            outcome = row["context"]["status"]
            activity = (f'{row["features"]["connection_count"]} connections · '
                        f'{row["features"]["distinct_destination_port_count"]} ports')
            status_cells = [badge(row["rule"]["status"]), badge(row["ml"]["status"]),
                            '—', '—', '—', badge(outcome)]
        search = f'{case_id} {row["source_id"]} {outcome} {row.get("matching_approval_ref") or ""}'
        attributes = (f'data-modality="{h(row["modality"])}" '
                      f'data-search="{h(search.lower())}"')
        summary.append(
            f'<tr {attributes}><td><a href="#case-{h(case_id)}">{h(case_id)}</a></td>'
            f'<td>{"SSH" if is_ssh else "Network"}</td><td>{h(activity)}</td>'
            + ''.join(f'<td>{cell}</td>' for cell in status_cells) + '</tr>'
        )
        results = (("Rule v1", row["rule"]), ("ML v1", row["ml"]),
                   ("OR v1", row["hybrid"]), ("Rule v2", row["v2_rule"]),
                   ("ML v2", row["v2_ml"]), ("OR v2", row["v2_hybrid"])) if is_ssh else (
                   ("Network rule", row["rule"]), ("Network ML", row["ml"]),
                   ("Context policy", row["context"]))
        details = []
        for title, result in results:
            version = result.get("detector_version", result.get("policy_version",
                                                             result.get("model_id", "")))
            score = result.get("score")
            score_note = (f'<p>Candidate score: {score:.6f} (uncalibrated)</p>'
                          if result.get("score_type") == "candidate_score" else '')
            context_note = (f'<p>Context: {h(result["context_status"])} · '
                            f'reference: {h(result["context_ref"] or "unavailable")}</p>'
                            if title == "Context policy" else '')
            details.append(
                f'<section class="result"><h4>{h(title)}</h4>{badge(result["status"])}'
                f'<p class="version">{h(version)}</p>{score_note}{context_note}'
                f'<p>Evidence: {evidence(row, result)}</p></section>'
            )
        source_rows = ''.join(
            f'<li id="line-{h(case_id)}-{number}"><code>L{number}</code>'
            f'<pre>{h(raw)}</pre></li>' for number, raw in row["source_rows"]
        )
        features = (f'v1 failures: {row["features"]["failure_count_5m"]}; '
                    f'ordered v2 failures: {row["ordered_features"]["failure_count_5m"]}'
                    if is_ssh else
                    f'{row["features"]["connection_count"]} connections; '
                    f'{row["features"]["distinct_destination_port_count"]} destination ports')
        cards.append(
            f'<article id="case-{h(case_id)}" {attributes}><div class="case-heading">'
            f'<div><small>{"SSH authentication" if is_ssh else "Zeek connections"}</small>'
            f'<h3>{h(case_id)}</h3></div>{badge(outcome)}</div>'
            f'<p>{h(features)} · {row["event_count"]} normalized events</p>'
            f'<p class="muted">Source <code>{h(row["source_id"])}</code> · SHA-256 '
            f'<code>{h(row["source_sha256"])}</code></p>'
            f'<div class="results">{"".join(details)}</div>'
            f'<details open><summary>Verified source lines ({len(row["source_rows"])})</summary>'
            f'<ol class="source-lines">{source_rows}</ol></details></article>'
        )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Frozen v2 lab challenge · SOC evidence</title>'
        '<style>:root{font-family:system-ui,sans-serif;color:#17283b;background:#f4f7fa}'
        '*{box-sizing:border-box}body{margin:0}header{background:#102c46;color:white;padding:2rem max(1rem,calc((100% - 1260px)/2))}'
        'header small{color:#aacfe6;text-transform:uppercase;letter-spacing:.1em}h1{margin:.2rem 0;font-size:2rem}'
        'main{max-width:1260px;margin:auto;padding:1.3rem}.note{background:#e6f0f8;border-left:4px solid #2473a1;padding:1rem}'
        '.toolbar{display:flex;gap:1rem;align-items:center;flex-wrap:wrap;margin:1.3rem 0}'
        'select,input{font:inherit;padding:.45rem;border:1px solid #a8bac8;border-radius:5px}'
        '.table-wrap{overflow:auto;background:white;border:1px solid #d8e2e9;border-radius:8px}'
        'table{border-collapse:collapse;width:100%;min-width:1050px}th,td{padding:.65rem;text-align:left;vertical-align:top;border-bottom:1px solid #e3eaf0}'
        'th{background:#eaf1f6;font-size:.85rem}a{color:#075b9a}.badge{display:inline-block;border-radius:99px;padding:.15rem .55rem;font-size:.82rem;white-space:nowrap}'
        '.review{background:#f9dfc5;color:#773b00}.planned{background:#d8eee4;color:#165b3c}.quiet{background:#e5ebf1;color:#455869}'
        'article{background:white;border:1px solid #d8e2e9;border-radius:9px;margin:1rem 0;padding:1rem 1.2rem}'
        '.case-heading{display:flex;justify-content:space-between;gap:1rem;align-items:center}.case-heading h3{margin:.2rem 0;font-size:1.35rem}'
        '.results{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:.65rem;margin:1rem 0}'
        '.result{border:1px solid #e0e8ee;border-radius:7px;padding:.7rem}.result h4{margin:0 0 .5rem}.result p{margin:.45rem 0}'
        '.version{font-size:.76rem;overflow-wrap:anywhere;color:#53677a}.muted{color:#597084}code{overflow-wrap:anywhere}'
        'pre{background:#f4f6f8;padding:.55rem;white-space:pre-wrap;overflow-wrap:anywhere;font-size:.82rem}'
        '.source-lines{padding-left:1.5rem}.source-lines li{scroll-margin-top:1rem}.source-lines li:target{background:#fff2c4}'
        '[hidden]{display:none!important}</style></head><body>'
        '<header><small>Frozen laboratory challenge · 1 December 2026</small>'
        '<h1>SOC evidence across SSH and network cases</h1>'
        f'<p>10 selected episodes · scored {h(snapshot["scored_at_utc"])} · static, read-only</p></header>'
        '<main><p class="note">This page reads only frozen detector findings and verified source fixtures. '
        'Reviewer labels and evaluation counts are kept in a separate report. '
        'Network “needs review” is triage guidance, not an attack verdict. '
        'The schedule is a project-authored laboratory record. Candidate ML scores are not calibrated probabilities. '
        'Wazuh output was not collected for these new cases.</p>'
        '<div class="toolbar"><label>Case type <select id="modality"><option value="all">All</option>'
        '<option value="ssh">SSH</option><option value="network">Network</option></select></label>'
        '<label>Search <input id="search" type="search" placeholder="Case, source, context"></label>'
        f'<span id="count">{len(rows)} cases shown</span></div>'
        '<div class="table-wrap"><table><thead><tr><th>Case</th><th>Type</th><th>Activity</th>'
        '<th>Rule</th><th>ML</th><th>SSH OR v1</th><th>SSH rule v2</th><th>SSH ML v2</th>'
        '<th>SSH OR v2 / network context</th></tr></thead><tbody>'
        + ''.join(summary) + '</tbody></table></div><h2>Evidence and versions</h2>'
        + ''.join(cards) +
        '<script>const m=document.querySelector("#modality"),q=document.querySelector("#search");'
        'function update(){let count=0,term=q.value.trim().toLowerCase();'
        'document.querySelectorAll("[data-modality]").forEach(el=>{let ok='
        '(m.value==="all"||el.dataset.modality===m.value)&&el.dataset.search.includes(term);'
        'el.hidden=!ok;if(ok&&el.tagName==="TR")count++});'
        'document.querySelector("#count").textContent=count+" cases shown"}'
        'm.addEventListener("input",update);q.addEventListener("input",update);'
        'document.addEventListener("click",e=>{const a=e.target.closest("a[href^=\\\"#line-\\\"]");'
        'if(a){const target=document.getElementById(a.hash.slice(1));'
        'if(target)target.closest("details").open=true}});update()</script>'
        '</main></body></html>\n'
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "demo/v2_challenge_2026-12-01/report.html")
    args = parser.parse_args(argv)
    snapshot, rows = build_view(ROOT)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render_html(snapshot, rows), encoding="utf-8")
    print(f"Rendered {len(rows)} frozen challenge cases: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

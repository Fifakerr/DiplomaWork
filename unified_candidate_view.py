"""Label-free, read-only view of v1 evidence and post-test candidates."""

import argparse
import html
import json
from pathlib import Path

from network_context_policy import POLICY_VERSION, apply_network_context
from prototype_contracts import validate_detector_result, validate_fusion_result
from unified_offline_dashboard import ROOT, build_dashboard


def build_candidate_view(root=ROOT):
    root = Path(root).resolve()
    base_rows = build_dashboard(root)
    candidate = json.loads((root / "demo/ssh_ordered_candidate/findings.json").read_text(
        encoding="utf-8"
    ))
    candidate_rows = candidate["observations"]
    by_id = {row["observation_id"]: row for row in candidate_rows}
    base_ssh_ids = {row["observation_id"] for row in base_rows
                    if row["case_type"] == "authentication"}
    if (len(candidate_rows) != 15 or len(by_id) != 15
            or set(by_id) != base_ssh_ids):
        raise ValueError("candidate SSH cases differ from original development/validation")
    combined = []
    for row in base_rows:
        item = dict(row)
        event_ids = {entry["event"]["event_id"] for entry in row["events"]}
        if row["case_type"] == "authentication":
            revised = by_id[row["observation_id"]]
            if (revised["source_id"] != row["source_id"]
                    or revised["source_sha256"] != row["source_sha256"]):
                raise ValueError("candidate SSH source differs from original")
            for key, version in (("rule_result", candidate["rule_version"]),
                                 ("ml_result", candidate["model_id"])):
                result = revised[key]
                validate_detector_result(result, observation_id=row["observation_id"],
                                         event_ids=event_ids, case_type="authentication")
                if result["detector_version"] != version:
                    raise ValueError("candidate SSH detector version differs")
            validate_fusion_result(revised["hybrid_result"],
                                   observation_id=row["observation_id"],
                                   event_ids=event_ids)
            item["candidate_v2"] = revised
            item["network_context"] = None
        else:
            context = apply_network_context(
                row["observation_id"],
                [entry["event"] for entry in row["events"]],
                row["rule_result"], row["ml_result"],
            )
            if context["policy_version"] != POLICY_VERSION:
                raise ValueError("network context policy version differs")
            if not set(context["evidence_event_ids"]) <= event_ids:
                raise ValueError("network context evidence escapes source")
            item["candidate_v2"] = None
            item["network_context"] = context
        combined.append(item)
    return combined


def render_html(rows):
    h = lambda value: html.escape(str(value), quote=True)
    summary = []
    cards = []
    for row in rows:
        observation_id = row["observation_id"]
        case = row["case_type"]
        revised = row["candidate_v2"]
        context = row["network_context"]
        v1_rule, v1_ml = row["rule_result"], row["ml_result"]
        v2_rule = revised["rule_result"] if revised else None
        v2_ml = revised["ml_result"] if revised else None
        old_status = row["hybrid_result"]["status"] if revised else "—"
        new_status = revised["hybrid_result"]["status"] if revised else "—"
        policy_status = context["status"] if context else "—"
        status = (f"{old_status} → {new_status}" if revised else policy_status)
        changes = bool(revised and (
            v1_rule["status"] != v2_rule["status"]
            or v1_ml["status"] != v2_ml["status"]
            or old_status != new_status
        ))
        attrs = (f'data-case="{h(case)}" data-changed="{str(changes).lower()}" '
                 f'data-search="{h((observation_id + " " + row["entity"] + " " + row["source_id"]).lower())}"')
        v1 = f'{v1_rule["status"]} / {v1_ml["status"]} ({v1_ml["score"]:.3f})'
        v2 = (f'{v2_rule["status"]} / {v2_ml["status"]} '
              f'({v2_ml["score"]:.3f})' if revised else "—")
        summary.append(
            f'<tr {attrs}><td><a href="#case-{h(observation_id)}">{h(observation_id)}</a></td>'
            f'<td>{"SSH" if revised else "Network"}</td><td>{h(row["activity"])}</td>'
            f'<td>{h(v1)}</td><td>{h(v2)}</td><td>{h(status)}</td>'
            f'<td>{"yes" if changes else "no"}</td></tr>'
        )
        references = list(dict.fromkeys([
            *v1_rule["evidence_event_ids"], *v1_ml["evidence_event_ids"],
            *([] if not revised else v2_rule["evidence_event_ids"]),
            *([] if not revised else v2_ml["evidence_event_ids"]),
            *([] if context is None else context["evidence_event_ids"]),
        ]))
        evidence = " ".join(
            f'<a href="#event-{h(observation_id)}-{h(ref)}">{h(ref)}</a>'
            for ref in references
        ) or "none"
        source_rows = []
        for item in row["events"]:
            event = item["event"]
            source_rows.append(
                f'<li id="event-{h(observation_id)}-{h(event["event_id"])}">'
                f'<code>{h(event["event_id"])}</code> · '
                f'<time>{h(event["event_time_utc"])}</time>'
                f'<pre>{h(item["raw_line"])}</pre></li>'
            )
        if revised:
            detail = (
                f'<p>Candidate rule: <b>{h(v2_rule["status"])}</b> · '
                f'<code>{h(v2_rule["detector_version"])}</code><br>'
                f'Candidate ML: <b>{h(v2_ml["status"])}</b> · '
                f'score {v2_ml["score"]:.6f} · '
                f'<code>{h(v2_ml["detector_version"])}</code><br>'
                f'OR fusion: {h(revised["hybrid_result"]["status"])} · '
                f'{h(revised["hybrid_result"]["policy_version"])}<br>'
                f'Ordering: {h(revised["ordering_policy_version"])}</p>'
            )
        else:
            detail = (
                f'<p>Context policy: <b>{h(context["status"])}</b> · '
                f'{h(context["context_status"])} · '
                f'<code>{h(context["policy_version"])}</code>. '
                'No independently sourced approval record is available for this dataset. '
                'Rule and ML decisions are preserved.</p>'
            )
        wazuh = row["wazuh_result"]
        wazuh_note = (f'Wazuh logtest {h(wazuh["version"])}: '
                      f'{wazuh["alert_count"]} per-line alerts'
                      if wazuh else 'Wazuh logtest: unavailable for network')
        cards.append(
            f'<article id="case-{h(observation_id)}" {attrs}>'
            f'<h3>{h(observation_id)} · {"SSH" if revised else "Network"}</h3>'
            f'<p>{h(row["entity"])} · {h(row["activity"])}</p>'
            f'<p>Baseline rule: <b>{h(v1_rule["status"])}</b> · '
            f'<code>{h(v1_rule["detector_version"])}</code><br>'
            f'Baseline ML: <b>{h(v1_ml["status"])}</b> · '
            f'score {v1_ml["score"]:.6f} · '
            f'<code>{h(v1_ml["detector_version"])}</code></p>'
            + detail +
            f'<p>{wazuh_note}</p><p>Detector evidence: {evidence}</p>'
            f'<p>Source ID <code>{h(row["source_id"])}</code> · SHA-256 '
            f'<code>{h(row["source_sha256"])}</code></p>'
            f'<details><summary>Source events ({len(source_rows)})</summary>'
            f'<ol>{"".join(source_rows)}</ol></details></article>'
        )
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Offline SOC candidate comparison</title>'
        '<style>body{font:15px/1.5 system-ui,sans-serif;margin:0;background:#f5f7fa;color:#17283b}'
        'header{background:#102c46;color:white;padding:1.5rem max(1rem,calc((100% - 1200px)/2))}'
        'main{max-width:1200px;margin:auto;padding:1rem}a{color:#075b9a}'
        '.note{background:#e7eef5;padding:.7rem 1rem}.controls{display:flex;gap:.8rem;flex-wrap:wrap}'
        'select,input{font:inherit;padding:.4rem}.table-wrap{overflow:auto;background:white}'
        'table{border-collapse:collapse;width:100%;min-width:900px}'
        'th,td{border-bottom:1px solid #dce4ec;padding:.55rem;text-align:left;vertical-align:top}'
        'th{background:#e7eef5}article{background:white;border:1px solid #dce4ec;'
        'border-radius:8px;padding:1rem;margin:1rem 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;'
        'background:#f4f6f8;padding:.5rem}code{overflow-wrap:anywhere}'
        'li{margin:.9rem 0;scroll-margin-top:1rem}li:target{background:#fff3c2}'
        '[hidden]{display:none!important}</style></head><body>'
        '<header><h1>Offline SOC candidate comparison</h1>'
        '<p>SSH source ordering and network authorization context · development/validation only</p></header>'
        '<main><p class="note">This page uses the original 29 selected cases, never the opened '
        'held-out cases. Scenario labels are absent. SSH candidate v2 resolves same-second order '
        'only from source lines. Network authorization context is unavailable in these fixtures; '
        'its policy preserves rule and ML outputs. Candidate scores are uncalibrated.</p>'
        f'<p id="count">{len(rows)} observations</p>'
        '<div class="controls"><label>Case <select id="case-filter"><option value="all">All</option>'
        '<option value="authentication">SSH</option><option value="network">Network</option>'
        '</select></label><label>Change <select id="change-filter"><option value="all">All</option>'
        '<option value="true">Changed</option></select></label>'
        '<label>Search <input id="search" type="search"></label></div>'
        '<div class="table-wrap"><table><thead><tr><th>Observation</th><th>Case</th>'
        '<th>Activity</th><th>Frozen rule / ML</th><th>SSH v2 rule / ML</th>'
        '<th>Fusion or network context</th><th>Changed</th></tr></thead><tbody>'
        + ''.join(summary) + '</tbody></table></div><h2>Evidence and versions</h2>'
        + ''.join(cards) +
        '<script>const c=document.querySelector("#case-filter"),'
        'd=document.querySelector("#change-filter"),q=document.querySelector("#search");'
        'function update(){let count=0;const term=q.value.trim().toLowerCase();'
        'document.querySelectorAll("[data-case]").forEach(el=>{const ok='
        '(c.value==="all"||el.dataset.case===c.value)&&'
        '(d.value==="all"||el.dataset.changed===d.value)&&'
        'el.dataset.search.includes(term);el.hidden=!ok;'
        'if(el.tagName==="TR"&&ok)count++});'
        'document.querySelector("#count").textContent=count+" observations shown"}'
        'for(const el of [c,d,q])el.addEventListener("input",update);update()</script>'
        '</main></body></html>\n'
    )


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "demo/unified_candidate_v2/report.html")
    args = parser.parse_args(argv)
    rows = build_candidate_view(ROOT)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render_html(rows), encoding="utf-8")
    print(f"Rendered {len(rows)} development/validation cases: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Replay the first Zeek network development sample through its rule."""

import argparse
import hashlib
import json
from collections import Counter
from datetime import timedelta
from pathlib import Path

from network_rule import DISTINCT_PORT_THRESHOLD, RULE_ID, WINDOW, detect_port_sweep
from network_zeek import parse_conn_jsonl
from prototype_contracts import utc_time, validate_detector_result


ROOT = Path(__file__).resolve().parent
DEFAULT_MANIFEST = ROOT / "tests/fixtures/network_dev_episodes_2026-11-27.json"


def replay(manifest_path=DEFAULT_MANIFEST, *, root=ROOT):
    root = Path(root).resolve()
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        raise ValueError("unsupported network manifest")
    fixture_root = (root / "tests/fixtures").resolve()
    source_path = (root / manifest["source"]).resolve()
    if not source_path.is_relative_to(fixture_root):
        raise ValueError("network source escapes committed fixtures")
    source_bytes = source_path.read_bytes()
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    if source_sha256 != manifest["source_sha256"]:
        raise ValueError("network source hash differs from manifest")
    source_id = "NETSRC-" + source_sha256[:12].upper()
    source_lines = source_bytes.decode("utf-8").splitlines()
    events, skipped = parse_conn_jsonl("\n".join(source_lines), source_id=source_id)
    assigned = set()
    observations = []
    bounds = []
    rule_version = "sha256:" + hashlib.sha256((root / "network_rule.py").read_bytes()).hexdigest()
    for episode in manifest["episodes"]:
        observation_id = episode["observation_id"]
        start = utc_time(episode["start_utc"])
        end_exclusive = utc_time(episode["end_utc"]) + timedelta(seconds=1)
        if start >= end_exclusive:
            raise ValueError(f"reversed network episode: {observation_id}")
        if any(start < other_end and other_start < end_exclusive
               for other_start, other_end in bounds):
            raise ValueError("network episode intervals overlap")
        bounds.append((start, end_exclusive))
        subset = [
            event for event in events
            if start <= utc_time(event["event_time_utc"]) < end_exclusive
        ]
        event_ids = {event["event_id"] for event in subset}
        if assigned & event_ids:
            raise ValueError("network event assigned to multiple observations")
        assigned |= event_ids
        finding = detect_port_sweep(subset)
        detector = {
            "result_id": f"{observation_id}:network-rule",
            "observation_id": observation_id,
            "case_type": "network",
            "window_start_utc": start.isoformat().replace("+00:00", "Z"),
            "window_end_utc": end_exclusive.isoformat().replace("+00:00", "Z"),
            "detector_id": RULE_ID,
            "detector_version": rule_version,
            "status": "matched" if finding else "no_match",
            "score_type": "boolean",
            "score": 1 if finding else 0,
            "evidence_event_ids": finding["evidence_event_ids"] if finding else [],
        }
        validate_detector_result(
            detector, observation_id=observation_id, event_ids=event_ids,
            case_type="network"
        )
        observations.append({
            "observation_id": observation_id,
            "window_start_utc": detector["window_start_utc"],
            "window_end_utc": detector["window_end_utc"],
            "events": subset,
            "connection_count": len(subset),
            "distinct_destination_port_count": len({
                event["network"]["resp_port"] for event in subset
            }),
            "conn_state_counts": dict(sorted(Counter(
                event["network"]["conn_state"] for event in subset
            ).items())),
            "rule_result": detector,
            "rule_detail": finding,
        })
    return {
        "schema_version": 1,
        "case_type": "network",
        "group_id": manifest["group_id"],
        "split": manifest["split"],
        "source_id": source_id,
        "source": manifest["source"],
        "source_sha256": source_sha256,
        "pcap_sha256": manifest["pcap_sha256"],
        "source_line_count": len(source_lines),
        "skipped_raw_refs": skipped,
        "unassigned_event_ids": sorted(
            {event["event_id"] for event in events} - assigned
        ),
        "rule_threshold": DISTINCT_PORT_THRESHOLD,
        "rule_window_seconds": int(WINDOW.total_seconds()),
        "observations": observations,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "demo/network_dev_rule.json")
    args = parser.parse_args(argv)
    result = replay(args.manifest)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    for observation in result["observations"]:
        print(f"{observation['observation_id']}: "
              f"{observation['connection_count']} connections, "
              f"{observation['distinct_destination_port_count']} destination ports, "
              f"{observation['rule_result']['status']}")
    print(f"Rule output: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

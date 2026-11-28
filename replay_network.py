"""Replay a bounded Zeek network sample through the frozen rule."""

import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

from network_rule import DISTINCT_PORT_THRESHOLD, RULE_ID, WINDOW, detect_port_sweep
from network_source import load_network_observations
from prototype_contracts import validate_detector_result


ROOT = Path(__file__).resolve().parent
DEFAULT_MANIFEST = ROOT / "tests/fixtures/network_dev_episodes_2026-11-27.json"


def replay(manifest_path=DEFAULT_MANIFEST, *, root=ROOT):
    root = Path(root).resolve()
    source = load_network_observations(manifest_path, root=root)
    observations = []
    rule_version = "sha256:" + hashlib.sha256((root / "network_rule.py").read_bytes()).hexdigest()
    for episode in source["observations"]:
        observation_id = episode["observation_id"]
        subset = episode["events"]
        event_ids = {event["event_id"] for event in subset}
        finding = detect_port_sweep(subset)
        detector = {
            "result_id": f"{observation_id}:network-rule",
            "observation_id": observation_id,
            "case_type": "network",
            "window_start_utc": episode["window_start_utc"],
            "window_end_utc": episode["window_end_utc"],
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
        "group_id": source["group_id"],
        "split": source["split"],
        "source_id": source["source_id"],
        "source": source["source"],
        "source_sha256": source["source_sha256"],
        "pcap_sha256": source["pcap_sha256"],
        "source_line_count": source["source_line_count"],
        "skipped_raw_refs": source["skipped_raw_refs"],
        "unassigned_event_ids": source["unassigned_event_ids"],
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

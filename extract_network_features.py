"""Produce label-free network episode features from committed Zeek sources."""

import argparse
import hashlib
import json
from pathlib import Path

from network_features import FEATURE_NAMES, FEATURE_SET_ID, extract_network_features
from network_source import load_network_observations


ROOT = Path(__file__).resolve().parent
DEFAULT_MANIFESTS = (
    ROOT / "tests/fixtures/network_dev_episodes_2026-11-27.json",
    ROOT / "tests/fixtures/network_nd02_episodes_2026-11-27.json",
)


def feature_set_version():
    digest = hashlib.sha256()
    for name in ("extract_network_features.py", "network_features.py",
                 "network_source.py", "network_zeek.py",
                 "prototype_contracts.py"):
        digest.update(name.encode("ascii") + b"\0")
        source = (ROOT / name).read_text(encoding="utf-8")
        digest.update(source.replace("\r\n", "\n").encode("utf-8"))
    return "sha256:" + digest.hexdigest()


def build_feature_dataset(manifest_paths=DEFAULT_MANIFESTS, *, root=ROOT):
    groups = []
    seen_groups = set()
    seen_observations = set()
    for manifest_path in manifest_paths:
        source = load_network_observations(manifest_path, root=root)
        if source["group_id"] in seen_groups:
            raise ValueError("duplicate network group")
        seen_groups.add(source["group_id"])
        if source["skipped_raw_refs"] or source["unassigned_event_ids"]:
            raise ValueError("network source has skipped or unassigned rows")
        records = []
        for observation in source["observations"]:
            observation_id = observation["observation_id"]
            if observation_id in seen_observations:
                raise ValueError("duplicate network observation across groups")
            seen_observations.add(observation_id)
            events = observation["events"]
            records.append({
                "observation_id": observation_id,
                "window_start_utc": observation["window_start_utc"],
                "window_end_utc": observation["window_end_utc"],
                "evidence_event_ids": [event["event_id"] for event in events],
                "features": extract_network_features(events),
            })
        groups.append({
            "group_id": source["group_id"],
            "split": source["split"],
            "source_id": source["source_id"],
            "source": source["source"],
            "source_sha256": source["source_sha256"],
            "pcap_sha256": source["pcap_sha256"],
            "source_line_count": source["source_line_count"],
            "skipped_raw_refs": source["skipped_raw_refs"],
            "unassigned_event_ids": source["unassigned_event_ids"],
            "observations": records,
        })
    return {
        "schema_version": 1,
        "case_type": "network",
        "feature_set_id": FEATURE_SET_ID,
        "feature_set_version": feature_set_version(),
        "feature_names": list(FEATURE_NAMES),
        "groups": groups,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", action="append", type=Path,
                        help="repeat to select specific committed groups")
    parser.add_argument("--output", type=Path,
                        default=ROOT / "demo/network_features.json")
    args = parser.parse_args(argv)
    result = build_feature_dataset(args.manifest or DEFAULT_MANIFESTS)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    for group in result["groups"]:
        print(f"{group['group_id']}: {len(group['observations'])} observations")
    print(f"Feature output: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Load bounded Zeek network observations without labels or detector outputs."""

import hashlib
import json
from datetime import timedelta
from pathlib import Path

from network_zeek import parse_conn_jsonl
from prototype_contracts import utc_time


ROOT = Path(__file__).resolve().parent


def load_network_observations(manifest_path, *, root=ROOT):
    """Verify a committed source and assign each TCP row to one observation."""
    root = Path(root).resolve()
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    manifest_fields = {
        "schema_version", "group_id", "split", "source", "source_sha256",
        "pcap_sha256", "episodes",
    }
    if not isinstance(manifest, dict) or set(manifest) != manifest_fields:
        raise ValueError("network manifest fields are invalid")
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1:
        raise ValueError("unsupported network manifest")
    if not isinstance(manifest["episodes"], list) or not manifest["episodes"]:
        raise ValueError("network manifest has no episodes")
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
    bounds = []
    observation_ids = set()
    observations = []
    for episode in manifest["episodes"]:
        if not isinstance(episode, dict) or set(episode) != {
            "observation_id", "start_utc", "end_utc"
        }:
            raise ValueError("network episode fields are invalid")
        observation_id = episode["observation_id"]
        if observation_id in observation_ids:
            raise ValueError(f"duplicate network observation: {observation_id}")
        observation_ids.add(observation_id)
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
        observations.append({
            "observation_id": observation_id,
            "window_start_utc": start.isoformat().replace("+00:00", "Z"),
            "window_end_utc": end_exclusive.isoformat().replace("+00:00", "Z"),
            "events": subset,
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
        "observations": observations,
    }

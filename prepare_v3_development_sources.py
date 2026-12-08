"""Prepare v3 development fixtures and reviewer-only packets from audited raw sources.

The output keeps construction intent labels separate from label-free manifests.
No detector, model, or score is imported or executed.
"""

import argparse
import hashlib
import json
import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

from audit_v3_development_capture import FREEZE, audit
from capture_ssh_lab import sanitize_log


ROOT = Path(__file__).resolve().parent
SOURCE_ROOT = ROOT / "lab_inbox"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if result.utcoffset() != timedelta(0):
        raise ValueError("source time must be UTC")
    return result


def require(condition, message):
    if not condition:
        raise ValueError(message)


def prepare_ssh(group, source_root, schedule_path=None):
    plan = json.loads((ROOT / "plans" / f"{group}.json").read_text(encoding="utf-8"))
    receipt = json.loads((source_root / group / "capture.json").read_text(encoding="utf-8"))
    offset = receipt["local_utc_offset"]
    require(len(offset) == 5 and offset[0] in "+-" and offset[1:].isdigit(), "invalid Kali UTC offset")
    offset = offset[:3] + ":" + offset[3:]
    manifest = {"schema_version": 1, "group_id": group, "split": "development", "episodes": []}
    labels = {"schema_version": 1, "group_id": group,
              "label_basis": "predeclared laboratory actions; reviewer intent labels are stored separately", "intent_labels": {}}
    targets = {}
    sections = []
    for declared, actual in zip(plan["episodes"], receipt["episodes"]):
        case = declared["episode_id"]
        raw = (source_root / group / actual["raw_file"]).read_bytes()
        clean = (source_root / group / actual["sanitised_file"]).read_bytes()
        expected = sanitize_log(raw, host=receipt["host"], host_alias=plan["host_alias"],
                                user=declared["user"], user_alias=declared["user_alias"])
        require(clean == expected, f"{case}: source sanitisation differs")
        relative = f"tests/fixtures/{case}.log"
        targets[ROOT / relative] = clean
        manifest["episodes"].append({
            "episode_id": case, "sample_kind": "controlled_lab", "source": relative,
            "source_sha256": sha(clean), "year": 2026, "utc_offset": offset,
            "start_utc": actual["action_start_utc"], "end_utc": actual["action_end_utc"],
        })
        labels["intent_labels"][case] = declared["label"]
        source_lines = clean.decode("utf-8").splitlines()
        sections.append(f"\n## {case}\n\nOperator record: {declared['action_note']}\n\n"
                        f"Action interval: `{actual['action_start_utc']}` to `{actual['action_end_utc']}`. "
                        f"Source SHA-256: `{sha(clean)}`.\n\n```text\n"
                        + "\n".join(f"L{i}: {line}" for i, line in enumerate(source_lines, 1)) + "\n```\n")
    manifest_name = f"tests/fixtures/{group}-episodes.json"
    labels_name = f"tests/fixtures/{group}-construction-labels.json"
    targets[ROOT / manifest_name] = (json.dumps(manifest, indent=2) + "\n").encode()
    targets[ROOT / labels_name] = (json.dumps(labels, indent=2) + "\n").encode()
    schedule_path = schedule_path or ROOT / "plans/v3_ssh_lab_schedule_2026-12-03.json"
    schedule = json.loads(schedule_path.read_text(encoding="utf-8"))
    packet = (
        f"# Independent review packet: {group}\n\n"
        "Give the reviewer only this packet. It contains operator records and pseudonymised SSH journal lines, "
        "without construction labels, model features, or detector outputs. Password logs corroborate attempts "
        "but cannot establish whether the actions were authorised. Each L-number refers to the committed source.\n\n"
        "For each case return an intent label (`benign`, `benign_unusual`, `simulated_attack`, or `uncertain`), "
        "a short basis with line references, reviewer ID, and actual UTC completion time.\n\n"
        "Project schedule (not organisational approval):\n\n```json\n"
        + json.dumps(schedule, indent=2) + "\n```\n" + "\n".join(sections) + "\n"
    )
    targets[ROOT / "docs" / f"{group}-review-packet.md"] = packet.encode()
    return targets


def prepare_network(group, source_root, schedule_path=None):
    plan = json.loads((ROOT / "plans" / f"{group}.json").read_text(encoding="utf-8"))
    capture_dir = source_root / group
    receipt = json.loads((capture_dir / "capture_receipt.json").read_text(encoding="utf-8"))
    source = (capture_dir / "zeek-conn.raw.jsonl").read_bytes()
    lines = source.decode("utf-8").splitlines()
    rows, uids = [], set()
    for line_number, line in enumerate(lines, 1):
        row = json.loads(line)
        require(isinstance(row, dict) and row.get("proto") == "tcp", f"{group} L{line_number}: not TCP")
        require(row.get("id.orig_h") == "127.0.0.1" and row.get("id.resp_h") == "127.0.0.1",
                f"{group} L{line_number}: non-loopback endpoint")
        uid, timestamp = row.get("uid"), row.get("ts")
        require(isinstance(uid, str) and uid not in uids, f"{group} L{line_number}: missing or duplicate UID")
        require(type(timestamp) in (int, float) and math.isfinite(timestamp),
                f"{group} L{line_number}: invalid timestamp")
        require(row.get("missed_bytes") == 0, f"{group} L{line_number}: Zeek missed bytes")
        uids.add(uid)
        rows.append((line_number, datetime.fromtimestamp(timestamp, timezone.utc), row))
    assigned = set()
    manifest_episodes, intent, behavior, sections = [], {}, {}, []
    for declared, actual in zip(plan["episodes"], receipt["episodes"]):
        case = declared["case_id"]
        start, end = utc(actual["start_utc"]), utc(actual["end_utc"]) + timedelta(seconds=1)
        subset = [(line_number, when, row) for line_number, when, row in rows if start <= when < end]
        refs = {line_number for line_number, _, _ in subset}
        require(not assigned & refs and len(subset) == declared["count"], f"{case}: Zeek count or overlap")
        assigned |= refs
        expected_ports = actual["destination_ports"]
        observed_ports = [row["id.resp_p"] for _, _, row in subset]
        first = declared["start_port"]
        if declared["kind"] == "service":
            expected_counts = Counter({first: (declared["count"] + 1) // 2,
                                       first + 1: declared["count"] // 2})
        elif declared["kind"] == "mixed":
            accepted = declared["count"] - 6
            expected_counts = Counter({first: (accepted + 1) // 2,
                                       first + 1: accepted // 2})
            expected_counts.update(range(first + 10, first + 16))
        else:
            expected_counts = Counter(range(first, first + declared["count"]))
        require(Counter(observed_ports) == expected_counts
                and set(expected_ports) == set(expected_counts), f"{case}: destination ports differ")
        states = Counter(row["conn_state"] for _, _, row in subset)
        if declared["kind"] == "service":
            require(states == {"SF": declared["count"]}, f"{case}: service state differs")
        elif declared["kind"] == "rejected":
            require(states == {"REJ": declared["count"]}, f"{case}: rejected state differs")
        else:
            require(states == {"SF": declared["count"] - 6, "REJ": 6}, f"{case}: mixed state differs")
        manifest_episodes.append({"observation_id": case, "start_utc": actual["start_utc"],
                                  "end_utc": actual["end_utc"]})
        intent[case] = declared["intent_label"]
        behavior[case] = declared["behavior_label"]
        summary = [f"L{line_number}: {when.isoformat().replace('+00:00', 'Z')} "
                   f"{row['id.orig_p']} -> {row['id.resp_p']} {row['conn_state']}"
                   for line_number, when, row in sorted(subset, key=lambda item: (item[1], item[0]))]
        sections.append(f"\n## {case}\n\nOperator record: {declared['action_note']}\n\n"
                        f"Action interval: `{actual['start_utc']}` to `{actual['end_utc']}`.\n\n```text\n"
                        + "\n".join(summary) + "\n```\n")
    require(assigned == {line_number for line_number, _, _ in rows}, f"{group}: unassigned Zeek rows")
    source_rel = f"tests/fixtures/{group}-zeek-conn.jsonl"
    manifest = {"schema_version": 1, "group_id": group, "split": "development",
                "source": source_rel, "source_sha256": sha(source), "pcap_sha256": receipt["pcap_sha256"],
                "episodes": manifest_episodes}
    labels = {"schema_version": 1, "group_id": group,
              "label_basis": "predeclared laboratory actions; reviewer intent labels are stored separately",
              "intent_labels": intent, "behavior_labels": behavior}
    targets = {
        ROOT / source_rel: source,
        ROOT / f"tests/fixtures/{group}-episodes.json": (json.dumps(manifest, indent=2) + "\n").encode(),
        ROOT / f"tests/fixtures/{group}-construction-labels.json": (json.dumps(labels, indent=2) + "\n").encode(),
    }
    schedule_path = schedule_path or ROOT / "plans/v3_network_lab_schedule_2026-12-03.json"
    schedule = json.loads(schedule_path.read_text(encoding="utf-8"))
    packet = (
        f"# Independent review packet: {group}\n\n"
        "Give the reviewer only this packet. It contains source rows, operator records, and the pre-capture "
        "project laboratory schedule, without construction labels, detector outputs, or features. Network "
        "rows alone cannot prove authorisation. `SF` is a completed connection; `REJ` is a rejected one.\n\n"
        f"Zeek source SHA-256: `{sha(source)}`. PCAP SHA-256: `{receipt['pcap_sha256']}`. "
        "Each L-number resolves to the committed JSONL source.\n\n"
        "For each case return an intent label (`benign`, `benign_unusual`, `simulated_attack`, or `uncertain`), "
        "a short basis with line references, reviewer ID, and actual UTC completion time.\n\n"
        "Project schedule (not organisational approval):\n\n```json\n"
        + json.dumps(schedule, indent=2) + "\n```\n" + "\n".join(sections) + "\n"
    )
    packet = packet.rstrip("\n") + "\n"
    targets[ROOT / "docs" / f"{group}-review-packet.md"] = packet.encode()
    return targets


def prepare(*, source_root=SOURCE_ROOT, write=False, groups=None, freeze_path=FREEZE):
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    selected = tuple(groups) if groups is not None else tuple(freeze["group_ids"])
    audit(source_root, groups=selected, freeze_path=freeze_path)
    schedules = [ROOT / name for name in freeze["sha256"] if "ssh" in name and "schedule" in name]
    network_schedules = [ROOT / name for name in freeze["sha256"]
                         if "network" in name and "schedule" in name]
    if any(group.startswith("ssh-") for group in selected):
        require(len(schedules) == 1, "freeze needs exactly one SSH laboratory schedule")
    if any(group.startswith("network-") for group in selected):
        require(len(network_schedules) == 1, "freeze needs exactly one network laboratory schedule")
    targets = {}
    for group in selected:
        if group.startswith("ssh-"):
            targets.update(prepare_ssh(group, source_root, schedules[0]))
        else:
            targets.update(prepare_network(group, source_root, network_schedules[0]))
    if write:
        existing = [str(path) for path in targets if path.exists()]
        if existing:
            raise FileExistsError(f"output already exists: {existing[0]}")
        for path, data in targets.items():
            path.write_bytes(data)
    return {"groups": len(selected), "outputs": len(targets), "written": write}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=SOURCE_ROOT)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--freeze", type=Path, default=FREEZE,
                        help="Registered pre-capture freeze (default: original v3 development freeze)")
    parser.add_argument("--group", action="append", dest="groups",
                        help="Prepare an audited registered group; repeat for multiple groups (default: all)")
    args = parser.parse_args(argv)
    print(json.dumps(prepare(source_root=args.source_root, write=args.write,
                             groups=args.groups, freeze_path=args.freeze), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

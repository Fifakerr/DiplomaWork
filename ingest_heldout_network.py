"""Audit a held-out Zeek source and prepare label-free manifests and review packets.

This source preparation does not run rules, extract ML features, or score data.
"""

import argparse
import hashlib
import json
import math
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError("receipt time must be UTC")
    return parsed


def prepare(run, source_path, *, date="20261130", approval_schedule=None,
            root=ROOT, write=False):
    datetime.strptime(date, "%Y%m%d")
    group_id = f"network-holdout-{date}-run{run:02}"
    date_text = f"{date[:4]}-{date[4:6]}-{date[6:8]}"
    plan_path = root / "plans" / f"{group_id}.json"
    capture_dir = root / "lab_inbox" / group_id
    plan_bytes = plan_path.read_bytes()
    plan = json.loads(plan_bytes)
    receipt = json.loads((capture_dir / "capture_receipt.json").read_text(encoding="utf-8"))
    if plan["group_id"] != group_id or receipt["group_id"] != group_id:
        raise ValueError("group ID mismatch")
    if receipt["plan_sha256"] != digest(plan_bytes):
        raise ValueError("capture used a different plan")
    if receipt["capture_script_sha256"] != digest((root / "capture_network_holdout.py").read_bytes()):
        raise ValueError("capture used a different script")
    pcap = capture_dir / receipt["pcap_file"]
    if digest(pcap.read_bytes()) != receipt["pcap_sha256"] or pcap.stat().st_size != receipt["pcap_size_bytes"]:
        raise ValueError("PCAP hash or size mismatch")
    if "0 packets dropped by kernel" not in receipt["tcpdump_stderr"]:
        raise ValueError("tcpdump did not report zero kernel drops")
    if len(receipt["episodes"]) != len(plan["episodes"]) != 5:
        raise ValueError("incomplete capture receipt")

    source_bytes = Path(source_path).read_bytes()
    source_lines = source_bytes.decode("utf-8").splitlines()
    rows = []
    uids = set()
    for line_number, line in enumerate(source_lines, 1):
        row = json.loads(line)
        if not isinstance(row, dict) or row.get("proto") != "tcp":
            raise ValueError(f"invalid TCP row L{line_number}")
        if row.get("id.orig_h") != "127.0.0.1" or row.get("id.resp_h") != "127.0.0.1":
            raise ValueError(f"non-loopback endpoint L{line_number}")
        if row.get("missed_bytes") != 0 or not isinstance(row.get("uid"), str) or row["uid"] in uids:
            raise ValueError(f"invalid or duplicate Zeek row L{line_number}")
        uids.add(row["uid"])
        timestamp = row.get("ts")
        if isinstance(timestamp, bool) or not isinstance(timestamp, (float, int)) or not math.isfinite(timestamp):
            raise ValueError(f"invalid timestamp L{line_number}")
        event_time = datetime.fromtimestamp(timestamp, timezone.utc)
        rows.append((line_number, event_time, row))

    manifest_episodes = []
    packet_sections = []
    assigned = set()
    for declared, actual in zip(plan["episodes"], receipt["episodes"]):
        case_id = declared["case_id"]
        if actual["case_id"] != case_id or actual["construction_label"] != declared["label"]:
            raise ValueError(f"receipt differs from plan: {case_id}")
        start, end = utc(actual["start_utc"]), utc(actual["end_utc"]) + timedelta(seconds=1)
        subset = [(line_number, when, row) for line_number, when, row in rows if start <= when < end]
        refs = {line_number for line_number, _, _ in subset}
        if assigned & refs or len(subset) != declared["count"] or actual["attempts"] != declared["count"]:
            raise ValueError(f"row count or interval mismatch: {case_id}")
        assigned |= refs
        observed_ports = [row["id.resp_p"] for _, _, row in subset]
        expected_ports = actual["destination_ports"]
        if declared["kind"] == "service":
            expected_set = {declared["start_port"], declared["start_port"] + 1}
            expected_state = "SF"
            if set(observed_ports) != expected_set or set(expected_ports) != expected_set:
                raise ValueError(f"service ports differ: {case_id}")
            expected_counts = {
                declared["start_port"]: (declared["count"] + 1) // 2,
                declared["start_port"] + 1: declared["count"] // 2,
            }
            if Counter(observed_ports) != expected_counts:
                raise ValueError(f"service connection counts differ: {case_id}")
        else:
            expected_set = set(range(declared["start_port"], declared["start_port"] + declared["count"]))
            expected_state = "REJ"
            if set(observed_ports) != expected_set or set(expected_ports) != expected_set:
                raise ValueError(f"rejected ports differ: {case_id}")
        if any(row["conn_state"] != expected_state for _, _, row in subset):
            raise ValueError(f"connection states differ: {case_id}")
        manifest_episodes.append({
            "observation_id": case_id, "start_utc": actual["start_utc"], "end_utc": actual["end_utc"]
        })
        packet_sections.append(f"\n## Case {case_id}\n\nOperator record: {declared['action_note']}\n\nRecorded action interval: `{actual['start_utc']}` through `{actual['end_utc']}`.\n\n```text\nline  UTC time          origin port -> destination port  state")
        for line_number, when, row in sorted(subset, key=lambda item: (item[1], item[0])):
            packet_sections.append(
                f"L{line_number:<4} {when.strftime('%H:%M:%S.%f')[:-3]:<17} "
                f"{row['id.orig_p']:>5} -> {row['id.resp_p']:<5}  {row['conn_state']}"
            )
        packet_sections.append("```\n")
    if assigned != {line_number for line_number, _, _ in rows}:
        raise ValueError("Zeek source contains unassigned rows")

    fixture_name = f"network_holdout_{date_text}_run{run:02}_zeek_conn.jsonl"
    source_rel = f"tests/fixtures/{fixture_name}"
    manifest = {
        "schema_version": 1, "group_id": group_id, "split": "held_out_test",
        "source": source_rel, "source_sha256": digest(source_bytes),
        "pcap_sha256": receipt["pcap_sha256"], "episodes": manifest_episodes,
    }
    labels = {
        "schema_version": 1, "group_id": group_id,
        "label_basis": "predeclared controlled loopback actions; independent review pending",
        "labels": {episode["case_id"]: episode["label"] for episode in plan["episodes"]},
    }
    schedule_section = ""
    if approval_schedule is not None:
        schedule = json.loads(Path(approval_schedule).read_text(encoding="utf-8"))
        if (schedule.get("schema_version") != 1
                or not isinstance(schedule.get("approvals"), list)):
            raise ValueError("invalid lab approval schedule")
        schedule_section = (
            "\nPre-capture project laboratory schedule (not independent organisational approval):\n\n"
            "```json\n" + json.dumps(schedule, ensure_ascii=False, indent=2) + "\n```\n"
        )
    packet = (
        f"# Independent review packet: network hold-out {run:02}\n\n"
        "Give the reviewer only this packet. It contains the operator record and original Zeek connection rows, "
        "without construction labels, features, rule outputs, or ML scores. All endpoints are 127.0.0.1. "
        "The operator record establishes authorisation context; network rows alone do not.\n\n"
        f"Zeek source SHA-256: `{digest(source_bytes)}`. PCAP SHA-256: `{receipt['pcap_sha256']}`. "
        "Each L-number is a line in the exact JSONL source. `SF` means a completed connection; "
        "`REJ` means a rejected connection.\n\n"
        "For each case return one of `benign`, `benign_unusual`, `simulated_attack`, or `uncertain`; "
        "a short basis; reviewer ID; and completion time UTC. Use `uncertain` if the record and rows disagree.\n"
        + schedule_section + "\n".join(packet_sections) + "\n"
    )
    if write:
        targets = {
            root / source_rel: source_bytes,
            root / "tests/fixtures" / f"network_holdout_{date_text}_run{run:02}_episodes.json": (json.dumps(manifest, indent=2) + "\n").encode(),
            root / "tests/fixtures" / f"network_holdout_{date_text}_run{run:02}_scenario_labels.json": (json.dumps(labels, indent=2) + "\n").encode(),
            root / "docs" / f"NETWORK_HOLDOUT_RUN{run:02}_REVIEW_PACKET_{date_text}.md": packet.encode(),
        }
        if any(path.exists() for path in targets):
            raise FileExistsError("a prepared source or packet already exists")
        for path, data in targets.items():
            path.write_bytes(data)
    return {"group_id": group_id, "source_rows": len(rows), "source_sha256": digest(source_bytes), "written": write}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, choices=(1, 2), required=True)
    parser.add_argument("--date", default="20261130", help="UTC capture date YYYYMMDD")
    parser.add_argument("--zeek-jsonl", type=Path, required=True)
    parser.add_argument("--approval-schedule", type=Path,
                        help="pre-capture lab schedule to include in reviewer packet")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    print(json.dumps(prepare(args.run, args.zeek_jsonl, date=args.date,
                             approval_schedule=args.approval_schedule,
                             write=args.write), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

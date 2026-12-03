"""Capture preregistered v3 localhost network episodes, without detectors."""

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from capture_network_holdout import (HOST, rejected_connections,
                                     service_connections, sha256, utc_now)


GROUP = re.compile(r"network-(dev|val)-(\d{8})-run\d{2}\Z")
GAP_SECONDS = 35


def utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("time must specify UTC")
    return parsed


def validate_plan(plan):
    if not isinstance(plan, dict) or set(plan) != {"schema_version", "group_id", "split", "prepared_at_utc", "episodes"}:
        raise ValueError("invalid v3 network plan fields")
    if plan["schema_version"] != 1:
        raise ValueError("invalid v3 network plan version")
    match = GROUP.fullmatch(plan["group_id"])
    if match is None or plan["split"] != ("development" if match[1] == "dev" else "validation"):
        raise ValueError("network group split or ID invalid")
    datetime.strptime(match[2], "%Y%m%d")
    prepared = utc(plan["prepared_at_utc"])
    episodes = plan["episodes"]
    if not isinstance(episodes, list) or len(episodes) != 5:
        raise ValueError("network group needs five episodes")
    ids, ports = set(), set()
    for row in episodes:
        if set(row) != {"case_id", "kind", "start_port", "count", "pause_seconds", "intent_label", "behavior_label", "action_note", "start_utc", "end_utc"}:
            raise ValueError("invalid v3 network episode fields")
        if row["case_id"] in ids or not re.fullmatch(r"[A-Z0-9-]+", row["case_id"]):
            raise ValueError("duplicate or invalid network case ID")
        ids.add(row["case_id"])
        if row["kind"] not in {"service", "rejected", "mixed"}:
            raise ValueError("unsupported network action")
        if type(row["count"]) is not int or not 2 <= row["count"] <= 30:
            raise ValueError("network count invalid")
        if type(row["start_port"]) is not int or not 30000 <= row["start_port"] <= 40000:
            raise ValueError("network port invalid")
        if type(row["pause_seconds"]) not in (float, int) or not 0.02 <= row["pause_seconds"] <= 8:
            raise ValueError("network pause invalid")
        if row["intent_label"] not in {"benign", "benign_unusual", "simulated_attack"}:
            raise ValueError("intent label invalid")
        expected_behavior = {"service": "service_traffic", "rejected": "port_sweep", "mixed": "mixed_traffic"}[row["kind"]]
        if row["behavior_label"] != expected_behavior:
            raise ValueError("behavior label differs from action")
        if not isinstance(row["action_note"], str) or not row["action_note"].strip():
            raise ValueError("network action note missing")
        start, end = utc(row["start_utc"]), utc(row["end_utc"])
        if not prepared < start < end or end - start > timedelta(minutes=2):
            raise ValueError("network action slot invalid")
        if start.strftime("%Y%m%d") != match[2]:
            raise ValueError("network slot date differs from group date")
        if row["kind"] == "mixed" and row["count"] < 8:
            raise ValueError("mixed action needs at least eight connections")
        if row["kind"] == "service":
            used = {row["start_port"], row["start_port"] + 1}
        elif row["kind"] == "mixed":
            used = {row["start_port"], row["start_port"] + 1,
                    *(row["start_port"] + 10 + i for i in range(6))}
        else:
            used = set(range(row["start_port"], row["start_port"] + row["count"]))
        if ports & used:
            raise ValueError("network ports overlap")
        ports |= used
    for earlier, later in zip(episodes, episodes[1:]):
        if (utc(later["start_utc"]) - utc(earlier["end_utc"])).total_seconds() < GAP_SECONDS:
            raise ValueError("network episodes need 35-second slot gap")
    return match[2]


def _save(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def capture(plan, plan_bytes, output_root, owner):
    if os.name != "posix" or os.geteuid() != 0:
        raise RuntimeError("network capture must run as root inside Kali")
    import pwd
    group_date = validate_plan(plan)
    if datetime.now(timezone.utc).strftime("%Y%m%d") != group_date:
        raise ValueError("network group date differs from Kali UTC date")
    if utc(plan["prepared_at_utc"]) >= datetime.now(timezone.utc):
        raise ValueError("plan must precede capture")
    root = output_root.resolve()
    if any((parent / ".git").exists() for parent in (root, *root.parents)):
        raise ValueError("raw capture must be outside Git")
    group_dir = root / plan["group_id"]
    if group_dir.exists():
        raise FileExistsError(group_dir)
    if datetime.now(timezone.utc) >= utc(plan["episodes"][0]["end_utc"]):
        raise RuntimeError("first network slot has expired")
    group_dir.mkdir(parents=True)
    (group_dir / "plan.json").write_bytes(plan_bytes)
    pcap, receipt_path = group_dir / "loopback-network.pcap", group_dir / "capture_receipt.json"
    command = ["tcpdump", "-i", "lo", "-nn", "-U", "-s", "0", "-w", str(pcap), "tcp and host 127.0.0.1"]
    receipt = {"schema_version": 1, "group_id": plan["group_id"], "split": plan["split"],
               "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(),
               "capture_script_sha256": sha256(Path(__file__)), "interface": "lo", "address": HOST,
               "capture_filter": command[-1], "episodes": []}
    _save(receipt_path, receipt)
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(2)
        if process.poll() is not None:
            raise RuntimeError("tcpdump exited before capture")
        previous_end = None
        for row in plan["episodes"]:
            start, end = utc(row["start_utc"]), utc(row["end_utc"])
            remaining = (start - datetime.now(timezone.utc)).total_seconds()
            if remaining > 0:
                print(f"Waiting {remaining:.0f}s for {row['case_id']}", flush=True)
                time.sleep(remaining)
            actual_start = datetime.now(timezone.utc)
            if not start <= actual_start < end:
                raise RuntimeError(f"network slot missed: {row['case_id']}")
            if previous_end and (actual_start - previous_end).total_seconds() < GAP_SECONDS:
                raise RuntimeError("network gap under 35 seconds")
            if row["kind"] == "mixed":
                accepted = service_connections(row["start_port"], row["count"] - 6, row["pause_seconds"])
                refused = rejected_connections(row["start_port"] + 10, 6, row["pause_seconds"])
                details = {"attempts": row["count"],
                           "destination_ports": accepted["destination_ports"] + refused["destination_ports"],
                           "accepted_by_port": accepted["accepted_by_port"], "refused": refused["refused"]}
            else:
                action = service_connections if row["kind"] == "service" else rejected_connections
                details = action(row["start_port"], row["count"], row["pause_seconds"])
            actual_end = datetime.now(timezone.utc)
            previous_end = actual_end
            status = "complete" if actual_end < end else "needs_review"
            receipt["episodes"].append({"case_id": row["case_id"], "start_utc": actual_start.isoformat().replace("+00:00", "Z"),
                                        "end_utc": actual_end.isoformat().replace("+00:00", "Z"), "status": status, **details})
            _save(receipt_path, receipt)
            print(f"{row['case_id']}: {status}; {details['attempts']} connections", flush=True)
            if status != "complete":
                raise RuntimeError("network action exceeded slot; source retained")
        time.sleep(3)
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
        _, stderr = process.communicate(timeout=15)
        receipt["tcpdump_stderr"] = stderr
        if pcap.exists():
            receipt["pcap_file"] = pcap.name
            receipt["pcap_size_bytes"] = pcap.stat().st_size
            receipt["pcap_sha256"] = sha256(pcap)
        _save(receipt_path, receipt)
        identity = pwd.getpwnam(owner)
        for path in (group_dir, group_dir / "plan.json", pcap, receipt_path):
            if path.exists():
                os.chown(path, identity.pw_uid, identity.pw_gid)
    if process.returncode != 0 or pcap.stat().st_size < 24:
        raise RuntimeError(f"tcpdump failed: {stderr}")
    return receipt_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, default=Path.home() / "network-capture-raw")
    parser.add_argument("--owner", default="kali")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    plan_bytes = args.plan.read_bytes()
    plan = json.loads(plan_bytes)
    validate_plan(plan)
    if args.dry_run:
        print(f"{plan['group_id']}: {len(plan['episodes'])} network episodes; slots valid")
        return 0
    capture(plan, plan_bytes, args.output_root, args.owner)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

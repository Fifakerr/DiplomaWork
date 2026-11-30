"""Capture predeclared localhost network episodes without scoring detectors."""

import argparse
import errno
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


HOST = "127.0.0.1"
GAP_SECONDS = 35
GROUP_PATTERN = re.compile(r"network-holdout-(\d{8})-run\d{2}\Z")
LABELS = {"benign", "benign_unusual", "simulated_attack"}


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_plan(plan):
    if not isinstance(plan, dict) or set(plan) != {
        "schema_version", "group_id", "split", "prepared_at_utc", "episodes"
    }:
        raise ValueError("invalid plan fields")
    if plan["schema_version"] != 1 or plan["split"] != "held_out_test":
        raise ValueError("invalid plan version or split")
    group = plan["group_id"]
    match = GROUP_PATTERN.fullmatch(group) if isinstance(group, str) else None
    if match is None:
        raise ValueError("invalid held-out network group ID")
    try:
        datetime.strptime(match[1], "%Y%m%d")
        prepared = datetime.fromisoformat(plan["prepared_at_utc"].replace("Z", "+00:00"))
    except (TypeError, ValueError) as exc:
        raise ValueError("invalid plan date") from exc
    if prepared.utcoffset() is None or prepared.utcoffset().total_seconds() != 0:
        raise ValueError("prepared_at_utc must be UTC")
    episodes = plan["episodes"]
    if not isinstance(episodes, list) or len(episodes) != 5:
        raise ValueError("expected exactly five planned episodes")
    ids, ports = set(), set()
    for episode in episodes:
        if not isinstance(episode, dict) or set(episode) != {
            "case_id", "kind", "start_port", "count", "pause_seconds", "label", "action_note"
        }:
            raise ValueError("invalid episode fields")
        case_id = episode["case_id"]
        if not isinstance(case_id, str) or not re.fullmatch(r"[A-Z0-9-]+", case_id) or case_id in ids:
            raise ValueError("invalid or duplicate case ID")
        ids.add(case_id)
        kind = episode["kind"]
        count = episode["count"]
        start = episode["start_port"]
        pause = episode["pause_seconds"]
        if kind not in {"service", "rejected"} or isinstance(count, bool) or not isinstance(count, int) or not 2 <= count <= 30:
            raise ValueError("invalid action or count")
        if isinstance(start, bool) or not isinstance(start, int) or not 30000 <= start <= 40000:
            raise ValueError("invalid port")
        if isinstance(pause, bool) or not isinstance(pause, (float, int)) or not 0.02 <= pause <= 8.0:
            raise ValueError("invalid pause")
        if episode["label"] not in LABELS or not isinstance(episode["action_note"], str) or not episode["action_note"].strip():
            raise ValueError("missing scenario basis")
        used = set(range(start, start + (2 if kind == "service" else count)))
        if ports & used or max(used) > 65535:
            raise ValueError("planned ports overlap or are invalid")
        ports |= used
    return match[1]


def service_connections(start_port, count, pause):
    destinations = (start_port, start_port + 1)
    expected = {port: sum(i % 2 == index for i in range(count)) for index, port in enumerate(destinations)}
    accepted = {port: 0 for port in destinations}
    servers, workers = {}, []
    try:
        for port in destinations:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((HOST, port))
            server.listen(20)
            server.settimeout(15)
            servers[port] = server

        def accept_connections(port):
            for _ in range(expected[port]):
                connection, _ = servers[port].accept()
                with connection:
                    connection.recv(1)
                accepted[port] += 1

        for port in destinations:
            worker = threading.Thread(target=accept_connections, args=(port,), daemon=True)
            worker.start()
            workers.append(worker)
        for index in range(count):
            with socket.create_connection((HOST, destinations[index % 2]), timeout=2) as connection:
                connection.sendall(b"x")
            time.sleep(pause)
        for worker in workers:
            worker.join(timeout=15)
        if any(worker.is_alive() for worker in workers) or accepted != expected:
            raise RuntimeError(f"temporary services accepted {accepted}; expected {expected}")
    finally:
        for server in servers.values():
            server.close()
    return {"attempts": count, "destination_ports": list(destinations), "accepted_by_port": accepted}


def rejected_connections(start_port, count, pause):
    destinations = list(range(start_port, start_port + count))
    for port in destinations:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            result = connection.connect_ex((HOST, port))
            if result != errno.ECONNREFUSED:
                raise RuntimeError(f"planned closed port {port} returned {result}")
        time.sleep(pause)
    return {"attempts": count, "destination_ports": destinations, "refused": count}


def capture(plan, plan_bytes, output_root, owner, previous_receipt=None):
    if os.name != "posix" or os.geteuid() != 0:
        raise RuntimeError("live network capture must run as root inside Kali")
    import pwd
    group_date = validate_plan(plan)
    if datetime.now(timezone.utc).strftime("%Y%m%d") != group_date:
        raise ValueError("group ID date must match the guest UTC capture date")
    if datetime.fromisoformat(plan["prepared_at_utc"].replace("Z", "+00:00")) >= datetime.now(timezone.utc):
        raise ValueError("plan must precede capture")
    resolved_root = output_root.resolve()
    if any((parent / ".git").exists() for parent in (resolved_root, *resolved_root.parents)):
        raise ValueError("raw output must be outside Git")
    output_dir = output_root / plan["group_id"]
    if output_dir.exists():
        raise FileExistsError(output_dir)
    if previous_receipt is not None:
        prior = json.loads(previous_receipt.read_text(encoding="utf-8"))
        if not prior.get("episodes") or prior["group_id"] == plan["group_id"]:
            raise ValueError("invalid previous group receipt")
        last_end = datetime.fromisoformat(prior["episodes"][-1]["end_utc"].replace("Z", "+00:00"))
        remaining = GAP_SECONDS - (datetime.now(timezone.utc) - last_end).total_seconds()
        if remaining > 0:
            time.sleep(remaining)
    output_dir.mkdir(parents=True)
    (output_dir / "plan.json").write_bytes(plan_bytes)
    pcap = output_dir / "loopback-network.pcap"
    receipt_path = output_dir / "capture_receipt.json"
    command = ["tcpdump", "-i", "lo", "-nn", "-U", "-s", "0", "-w", str(pcap), "tcp and host 127.0.0.1"]
    receipt = {
        "schema_version": 1, "group_id": plan["group_id"], "split": "held_out_test",
        "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(), "capture_script_sha256": sha256(Path(__file__)),
        "interface": "lo", "address": HOST, "capture_filter": command[-1], "episodes": []
    }
    process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    try:
        time.sleep(2)
        if process.poll() is not None:
            raise RuntimeError("tcpdump exited before actions started")
        for index, episode in enumerate(plan["episodes"]):
            if index:
                time.sleep(GAP_SECONDS)
            if datetime.now(timezone.utc).strftime("%Y%m%d") != group_date:
                raise RuntimeError("UTC date changed during capture")
            started = utc_now()
            action = service_connections if episode["kind"] == "service" else rejected_connections
            details = action(episode["start_port"], episode["count"], episode["pause_seconds"])
            ended = utc_now()
            receipt["episodes"].append({
                "case_id": episode["case_id"], "construction_label": episode["label"],
                "action_note": episode["action_note"], "start_utc": started, "end_utc": ended,
                "pause_seconds": episode["pause_seconds"], **details
            })
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
            print(f"Completed {episode['case_id']}: {details['attempts']} connections", flush=True)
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
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        identity = pwd.getpwnam(owner)
        for path in (output_dir, output_dir / "plan.json", pcap, receipt_path):
            if path.exists():
                os.chown(path, identity.pw_uid, identity.pw_gid)
    if process.returncode != 0 or pcap.stat().st_size < 24:
        raise RuntimeError(f"tcpdump failed: {stderr}")
    print(f"PCAP {receipt['pcap_size_bytes']} bytes: {receipt['pcap_sha256']}")
    return receipt_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, default=Path.home() / "network-capture-raw")
    parser.add_argument("--owner", default="kali")
    parser.add_argument("--previous-receipt", type=Path)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    plan_bytes = args.plan.read_bytes()
    plan = json.loads(plan_bytes.decode("utf-8"))
    validate_plan(plan)
    if args.dry_run:
        print(f"{plan['group_id']}: {len(plan['episodes'])} declared held-out episodes")
        return 0
    capture(plan, plan_bytes, args.output_root, args.owner, args.previous_receipt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

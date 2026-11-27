"""Capture three predeclared loopback connection episodes in Kali.

Run as root only inside the authorised Kali VM. The destination is fixed to
127.0.0.1; no external network target or persistent service is involved.
"""

import argparse
import hashlib
import json
import os
import pwd
import signal
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


GROUP_ID = "network-dev-20261127-run02"
HOST = "127.0.0.1"
GAP_SECONDS = 35
CAPTURE_DRAIN_SECONDS = 3


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace(
        "+00:00", "Z"
    )


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def single_port_connections():
    accepted = []
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, 28080))
    server.listen(32)
    server.settimeout(10)

    def accept_connections():
        try:
            for _ in range(25):
                connection, _ = server.accept()
                connection.recv(1)
                accepted.append(1)
                connection.close()
        finally:
            server.close()

    worker = threading.Thread(target=accept_connections, daemon=True)
    worker.start()
    for _ in range(25):
        with socket.create_connection((HOST, 28080), timeout=2) as connection:
            connection.sendall(b"x")
        time.sleep(0.04)
    worker.join(timeout=10)
    if worker.is_alive() or len(accepted) != 25:
        raise RuntimeError(f"single-port listener accepted {len(accepted)} of 25")
    return {"attempts": 25, "destination_ports": [28080], "accepted": 25}


def closed_port_sweep(start_port):
    refused = 0
    ports = list(range(start_port, start_port + 16))
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            result = connection.connect_ex((HOST, port))
            if result == 0:
                raise RuntimeError(f"planned closed port is listening: {port}")
            refused += 1
        time.sleep(0.04)
    return {"attempts": 16, "destination_ports": ports, "refused": refused}


def capture(output_dir, owner):
    if os.geteuid() != 0:
        raise RuntimeError("capture must run as root inside the Kali VM")
    if output_dir.exists():
        raise FileExistsError(f"capture directory already exists: {output_dir}")
    output_dir.mkdir(parents=True)
    pcap = output_dir / "loopback-network.pcap"
    receipt = output_dir / "capture_receipt.json"
    command = [
        "tcpdump", "-i", "lo", "-nn", "-U", "-s", "0",
        "-w", str(pcap), "tcp and host 127.0.0.1",
    ]
    process = subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True
    )
    episodes = []
    try:
        time.sleep(2)
        if process.poll() is not None:
            raise RuntimeError("tcpdump exited before actions started")
        actions = (
            ("ND01-A", "benign", single_port_connections),
            ("ND01-B", "benign_unusual", lambda: closed_port_sweep(28100)),
            ("ND01-C", "simulated_attack", lambda: closed_port_sweep(28200)),
        )
        for index, (case_id, label, action) in enumerate(actions):
            if index:
                print(f"Waiting {GAP_SECONDS} seconds before {case_id}", flush=True)
                time.sleep(GAP_SECONDS)
            start = utc_now()
            details = action()
            end = utc_now()
            episodes.append({
                "case_id": case_id,
                "construction_label": label,
                "start_utc": start,
                "end_utc": end,
                **details,
            })
            print(f"Completed {case_id}: {details['attempts']} connections", flush=True)
        print(f"Draining capture for {CAPTURE_DRAIN_SECONDS} seconds", flush=True)
        time.sleep(CAPTURE_DRAIN_SECONDS)
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGINT)
        _, tcpdump_stderr = process.communicate(timeout=15)
    if process.returncode != 0 or not pcap.exists() or pcap.stat().st_size < 24:
        raise RuntimeError(f"tcpdump failed: {tcpdump_stderr}")
    data = {
        "schema_version": 1,
        "group_id": GROUP_ID,
        "split": "development_engineering_only",
        "interface": "lo",
        "address": HOST,
        "capture_filter": command[-1],
        "capture_script_sha256": sha256(Path(__file__)),
        "pcap_file": pcap.name,
        "pcap_size_bytes": pcap.stat().st_size,
        "pcap_sha256": sha256(pcap),
        "tcpdump_stderr": tcpdump_stderr,
        "episodes": episodes,
    }
    receipt.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    identity = pwd.getpwnam(owner)
    for path in (output_dir, pcap, receipt):
        os.chown(path, identity.pw_uid, identity.pw_gid)
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--owner", default="kali")
    args = parser.parse_args(argv)
    result = capture(args.output_dir, args.owner)
    print(f"PCAP {result['pcap_size_bytes']} bytes: {result['pcap_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

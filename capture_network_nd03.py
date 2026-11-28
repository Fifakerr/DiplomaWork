"""Capture six predeclared ND03 loopback validation episodes in Kali."""

import argparse
import errno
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


GROUP_ID = "network-val-20261128-nd03-run01"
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


def two_service_connections():
    ports = (29280, 29281)
    expected = {29280: 13, 29281: 12}
    accepted = {port: 0 for port in ports}
    servers = {}
    workers = []
    try:
        for port in ports:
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

        for port in ports:
            worker = threading.Thread(target=accept_connections,
                                      args=(port,), daemon=True)
            worker.start()
            workers.append(worker)
        for index in range(25):
            port = ports[index % 2]
            with socket.create_connection((HOST, port), timeout=2) as connection:
                connection.sendall(b"x")
            time.sleep(0.04)
        for worker in workers:
            worker.join(timeout=15)
        if any(worker.is_alive() for worker in workers) or accepted != expected:
            raise RuntimeError(f"temporary services accepted {accepted}, expected {expected}")
    finally:
        for server in servers.values():
            server.close()
    return {"attempts": 25, "destination_ports": list(ports),
            "accepted_by_port": accepted}


def closed_port_attempts(start_port, count, pause_seconds):
    ports = list(range(start_port, start_port + count))
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as connection:
            connection.settimeout(2)
            result = connection.connect_ex((HOST, port))
            if result != errno.ECONNREFUSED:
                raise RuntimeError(f"planned closed port {port} returned {result}")
        time.sleep(pause_seconds)
    return {"attempts": count, "destination_ports": ports,
            "refused": count, "pause_seconds": pause_seconds}


def capture(output_dir, owner):
    if os.geteuid() != 0:
        raise RuntimeError("capture must run as root inside the Kali VM")
    if output_dir.exists():
        raise FileExistsError(f"capture directory already exists: {output_dir}")
    output_dir.mkdir(parents=True)
    pcap = output_dir / "loopback-network.pcap"
    receipt = output_dir / "capture_receipt.json"
    command = ["tcpdump", "-i", "lo", "-nn", "-U", "-s", "0",
               "-w", str(pcap), "tcp and host 127.0.0.1"]
    process = subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True
    )
    episodes = []
    try:
        time.sleep(2)
        if process.poll() is not None:
            raise RuntimeError("tcpdump exited before actions started")
        actions = (
            ("ND03-A", "benign", two_service_connections),
            ("ND03-B", "benign_unusual", lambda: closed_port_attempts(29300, 8, 0.10)),
            ("ND03-C", "benign_unusual", lambda: closed_port_attempts(29400, 11, 2.7)),
            ("ND03-D", "simulated_attack", lambda: closed_port_attempts(29500, 11, 2.7)),
            ("ND03-E", "simulated_attack", lambda: closed_port_attempts(29600, 9, 5.0)),
            ("ND03-F", "simulated_attack", lambda: closed_port_attempts(29700, 7, 0.10)),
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
        "split": "validation",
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

"""Link SSH password outcomes to TCP streams in a separately captured PCAP.

Uses installed TShark for offline packet fields. It never infers an attack
label or an authentication outcome from packet contents.
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from ssh_parser import parse_sshd_lines


_ENDPOINT = re.compile(r"\bfrom (?P<ip>\S+) port (?P<port>\d+) ssh2$")
BEFORE_SECONDS = 1
AFTER_SECONDS = 2


def _utc(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def load_auth_events(path, *, source_ref, year, utc_offset):
    lines = path.read_text(encoding="utf-8").splitlines()
    events, skipped = parse_sshd_lines(
        lines, source=source_ref, year=year, utc_offset=utc_offset
    )
    outcomes = []
    for event in events:
        line_number = int(event["raw_ref"].rsplit("#L", 1)[1])
        match = _ENDPOINT.search(lines[line_number - 1])
        if match is None:
            raise ValueError(f"parsed SSH event lacks a source endpoint: {event['raw_ref']}")
        source_ip = str(ipaddress.ip_address(match["ip"]))
        outcomes.append({
            **event,
            "source_ip": source_ip,
            "source_port": int(match["port"]),
        })
    return outcomes, skipped


def connections_from_tshark(tsv):
    """Build observed TCP intervals from TShark fields, requiring a client SYN."""
    connections = {}
    for row_number, row in enumerate(csv.reader(tsv.splitlines(), delimiter="\t"), 1):
        if len(row) != 9:
            raise ValueError(f"TShark row {row_number} has {len(row)} fields, expected 9")
        frame, epoch, src_ip, src_port, dst_ip, dst_port, stream, syn, ack = row
        if not stream or not epoch:
            continue
        number = int(stream)
        when = float(epoch)
        item = connections.setdefault(number, {
            "tcp_stream": number,
            "start_epoch": when,
            "end_epoch": when,
            "first_frame": int(frame),
            "last_frame": int(frame),
            "client_syn": None,
        })
        if when < item["start_epoch"]:
            item["start_epoch"] = when
            item["first_frame"] = int(frame)
        if when > item["end_epoch"]:
            item["end_epoch"] = when
            item["last_frame"] = int(frame)
        if syn.lower() in {"1", "true"} and ack.lower() in {"0", "false"} and dst_port == "22":
            candidate = {
                "source_ip": str(ipaddress.ip_address(src_ip)),
                "source_port": int(src_port),
                "destination_ip": str(ipaddress.ip_address(dst_ip)),
                "destination_port": 22,
                "syn_frame": int(frame),
            }
            if item["client_syn"] is None:
                item["client_syn"] = candidate
            elif item["client_syn"]["source_port"] != candidate["source_port"]:
                raise ValueError(f"TCP stream {number} contains conflicting client SYNs")
    return [item for item in connections.values() if item["client_syn"] is not None]


def join_auth_to_connections(events, connections, *, pcap_ref):
    matches = []
    for event in events:
        event_epoch = datetime.fromisoformat(
            event["event_time"].replace("Z", "+00:00")
        ).timestamp()
        candidates = [
            item for item in connections
            if item["client_syn"]["source_ip"] == event["source_ip"]
            and item["client_syn"]["source_port"] == event["source_port"]
            and item["client_syn"]["destination_ip"] == "127.0.0.1"
            and item["client_syn"]["destination_port"] == 22
            and item["start_epoch"] - BEFORE_SECONDS <= event_epoch
            <= item["end_epoch"] + AFTER_SECONDS
        ]
        result = {
            "auth_ref": event["raw_ref"],
            "auth_time_utc": event["event_time"],
            "auth_event_type": event["event_type"],
            "source_ip": event["source_ip"],
            "source_port": event["source_port"],
        }
        if len(candidates) == 1:
            item = candidates[0]
            result.update({
                "status": "matched",
                "tcp_stream": item["tcp_stream"],
                "pcap_syn_ref": f"{pcap_ref}#F{item['client_syn']['syn_frame']}",
                "pcap_start_utc": _utc(item["start_epoch"]),
                "pcap_end_utc": _utc(item["end_epoch"]),
            })
        else:
            result["status"] = "missing" if not candidates else "ambiguous"
            result["candidate_streams"] = [item["tcp_stream"] for item in candidates]
        matches.append(result)
    return matches


def read_pcap_fields(pcap):
    command = [
        "tshark", "-n", "-r", str(pcap), "-Y", "tcp.port == 22",
        "-T", "fields", "-E", "separator=/t",
        "-e", "frame.number", "-e", "frame.time_epoch",
        "-e", "ip.src", "-e", "tcp.srcport", "-e", "ip.dst",
        "-e", "tcp.dstport", "-e", "tcp.stream",
        "-e", "tcp.flags.syn", "-e", "tcp.flags.ack",
    ]
    return subprocess.run(
        command, check=True, capture_output=True, text=True, timeout=120
    ).stdout


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as file:
        for chunk in iter(lambda: file.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth-log", type=Path, required=True)
    parser.add_argument("--source-ref", required=True)
    parser.add_argument("--pcap", type=Path, required=True)
    parser.add_argument("--pcap-ref", required=True)
    parser.add_argument("--year", type=int, required=True)
    parser.add_argument("--utc-offset", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    events, skipped = load_auth_events(
        args.auth_log, source_ref=args.source_ref, year=args.year,
        utc_offset=args.utc_offset,
    )
    connections = connections_from_tshark(read_pcap_fields(args.pcap))
    matches = join_auth_to_connections(events, connections, pcap_ref=args.pcap_ref)
    result = {
        "auth_source": args.source_ref,
        "pcap_source": args.pcap_ref,
        "pcap_sha256": sha256_file(args.pcap),
        "matching_tolerance_seconds": {
            "before_connection": BEFORE_SECONDS,
            "after_connection": AFTER_SECONDS,
        },
        "parsed_auth_events": len(events),
        "skipped_auth_lines": len(skipped),
        "observed_tcp_streams": len(connections),
        "matches": matches,
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"{sum(m['status'] == 'matched' for m in matches)}/{len(matches)} auth events matched")
    print(args.output)
    return 0 if all(m["status"] == "matched" for m in matches) else 2


if __name__ == "__main__":
    raise SystemExit(main())

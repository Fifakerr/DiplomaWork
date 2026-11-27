"""Link SSH journal outcomes to Zeek conn.log records from the same capture.

Zeek connection metadata does not reveal authentication outcomes or intent.
Only IPs, ports and time are used to make a link; ambiguous links stay so.
"""

import argparse
import ipaddress
import json
import math
from datetime import datetime
from pathlib import Path

from join_ssh_pcap import AFTER_SECONDS, BEFORE_SECONDS, _utc, load_auth_events, sha256_file


def read_zeek_connections(path, *, source_ref):
    """Read JSON conn.log lines and keep explicit TCP connections to SSH/22."""
    connections = []
    skipped = []
    seen_uids = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        ref = f"{source_ref}#L{number}"
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid Zeek JSON at {ref}") from exc
        if not isinstance(row, dict):
            raise ValueError(f"Zeek row must be an object: {ref}")
        if row.get("proto") != "tcp" or row.get("id.resp_p") != 22:
            skipped.append(ref)
            continue
        uid = row.get("uid")
        if not isinstance(uid, str) or not uid or uid in seen_uids:
            raise ValueError(f"missing or duplicate Zeek uid: {ref}")
        seen_uids.add(uid)
        try:
            start = float(row["ts"])
            duration = float(row["duration"])
            source_ip = str(ipaddress.ip_address(row["id.orig_h"]))
            destination_ip = str(ipaddress.ip_address(row["id.resp_h"]))
            source_port = int(row["id.orig_p"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"incomplete SSH Zeek connection: {ref}") from exc
        if not math.isfinite(start) or not math.isfinite(duration) or duration < 0:
            raise ValueError(f"invalid Zeek connection time: {ref}")
        if not 0 < source_port <= 65535:
            raise ValueError(f"invalid Zeek source port: {ref}")
        connections.append({
            "raw_ref": ref,
            "uid": uid,
            "start_epoch": start,
            "end_epoch": start + duration,
            "source_ip": source_ip,
            "source_port": source_port,
            "destination_ip": destination_ip,
            "destination_port": 22,
            "service": row.get("service"),
            "conn_state": row.get("conn_state"),
            "missed_bytes": row.get("missed_bytes"),
        })
    return connections, skipped


def join_auth_to_zeek(events, connections):
    matches = []
    for event in events:
        event_epoch = datetime.fromisoformat(
            event["event_time"].replace("Z", "+00:00")
        ).timestamp()
        candidates = [
            row for row in connections
            if row["source_ip"] == event["source_ip"]
            and row["source_port"] == event["source_port"]
            and row["destination_ip"] == "127.0.0.1"
            and row["destination_port"] == 22
            and row["start_epoch"] - BEFORE_SECONDS <= event_epoch
            <= row["end_epoch"] + AFTER_SECONDS
        ]
        result = {
            "auth_ref": event["raw_ref"],
            "auth_time_utc": event["event_time"],
            "auth_event_type": event["event_type"],
            "source_ip": event["source_ip"],
            "source_port": event["source_port"],
        }
        if len(candidates) == 1:
            row = candidates[0]
            result.update({
                "status": "matched",
                "zeek_ref": row["raw_ref"],
                "zeek_uid": row["uid"],
                "connection_start_utc": _utc(row["start_epoch"]),
                "connection_end_utc": _utc(row["end_epoch"]),
                "service": row["service"],
                "conn_state": row["conn_state"],
                "missed_bytes": row["missed_bytes"],
            })
        else:
            result["status"] = "missing" if not candidates else "ambiguous"
            result["candidate_zeek_refs"] = [row["raw_ref"] for row in candidates]
        matches.append(result)
    return matches


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth-log", type=Path, required=True)
    parser.add_argument("--auth-source-ref", required=True)
    parser.add_argument("--zeek-log", type=Path, required=True)
    parser.add_argument("--zeek-source-ref", required=True)
    parser.add_argument("--year", type=int, required=True)
    parser.add_argument("--utc-offset", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    events, auth_skipped = load_auth_events(
        args.auth_log, source_ref=args.auth_source_ref,
        year=args.year, utc_offset=args.utc_offset,
    )
    connections, zeek_skipped = read_zeek_connections(
        args.zeek_log, source_ref=args.zeek_source_ref,
    )
    matches = join_auth_to_zeek(events, connections)
    result = {
        "auth_source": args.auth_source_ref,
        "zeek_source": args.zeek_source_ref,
        "zeek_sha256": sha256_file(args.zeek_log),
        "matching_tolerance_seconds": {
            "before_connection": BEFORE_SECONDS,
            "after_connection": AFTER_SECONDS,
        },
        "parsed_auth_events": len(events),
        "skipped_auth_lines": len(auth_skipped),
        "observed_ssh_connections": len(connections),
        "skipped_zeek_lines": len(zeek_skipped),
        "matches": matches,
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"{sum(m['status'] == 'matched' for m in matches)}/{len(matches)} auth events matched")
    return 0 if all(m["status"] == "matched" for m in matches) else 2


if __name__ == "__main__":
    raise SystemExit(main())

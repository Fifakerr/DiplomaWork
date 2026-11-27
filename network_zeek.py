"""Normalize Zeek JSON conn.log rows with source-line evidence references."""

import json
import math
from datetime import datetime, timezone

from prototype_contracts import validate_event


def parse_conn_jsonl(text, *, source_id):
    events = []
    skipped = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        raw_ref = f"{source_id}#L{line_number}"
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("not an object")
            if row["proto"] != "tcp":
                skipped.append({"raw_ref": raw_ref, "reason": "non_tcp"})
                continue
            timestamp = row["ts"]
            if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)) or not math.isfinite(timestamp):
                raise ValueError("invalid timestamp")
            event_time = datetime.fromtimestamp(timestamp, timezone.utc)
            envelope = {
                "schema_version": 1,
                "event_id": raw_ref,
                "case_type": "network",
                "source_id": source_id,
                "event_time_utc": event_time.isoformat(timespec="microseconds").replace("+00:00", "Z"),
                "ingest_time_utc": None,
                "host": None,
                "user": None,
                "event_type": "tcp_connection",
                "raw_ref": raw_ref,
                "network": {
                    "orig_ip": row["id.orig_h"],
                    "orig_port": row["id.orig_p"],
                    "resp_ip": row["id.resp_h"],
                    "resp_port": row["id.resp_p"],
                    "proto": "tcp",
                    "conn_state": row["conn_state"],
                    "zeek_uid": row["uid"],
                },
            }
            validate_event(envelope)
        except (KeyError, ValueError, TypeError, OverflowError) as exc:
            skipped.append({"raw_ref": raw_ref, "reason": type(exc).__name__})
            continue
        events.append(envelope)
    return events, skipped

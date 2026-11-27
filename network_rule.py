"""Offline network rule: many destination ports per origin/responder pair."""

from datetime import timedelta

from prototype_contracts import utc_time


WINDOW = timedelta(seconds=30)
DISTINCT_PORT_THRESHOLD = 8
RULE_ID = "network_distinct_destination_ports_30s"


def detect_port_sweep(events):
    """Return the first threshold crossing within a complete observation."""
    ordered = sorted(events, key=lambda event: utc_time(event["event_time_utc"]))
    for index, current in enumerate(ordered):
        end = utc_time(current["event_time_utc"])
        start = end - WINDOW
        connection = current["network"]
        same_pair = [
            event for event in ordered[:index + 1]
            if event["network"]["orig_ip"] == connection["orig_ip"]
            and event["network"]["resp_ip"] == connection["resp_ip"]
            and start <= utc_time(event["event_time_utc"]) <= end
        ]
        unique_ports = {}
        for event in same_pair:
            unique_ports.setdefault(event["network"]["resp_port"], event["event_id"])
        if len(unique_ports) >= DISTINCT_PORT_THRESHOLD:
            return {
                "rule_id": RULE_ID,
                "origin_ip": connection["orig_ip"],
                "responder_ip": connection["resp_ip"],
                "window_start_utc": start.isoformat().replace("+00:00", "Z"),
                "window_end_utc": end.isoformat().replace("+00:00", "Z"),
                "distinct_destination_port_count": len(unique_ports),
                "evidence_event_ids": list(unique_ports.values()),
            }
    return None

"""Label-free numeric features for a complete network observation."""

from statistics import median

from prototype_contracts import utc_time


FEATURE_SET_ID = "network-episode-v1"
FEATURE_NAMES = (
    "connection_count",
    "distinct_destination_port_count",
    "destination_port_diversity_ratio",
    "rej_fraction",
    "event_span_seconds",
    "median_interarrival_seconds",
)


def extract_network_features(events):
    """Aggregate TCP starts in one bounded episode; do not inspect labels."""
    if not events:
        raise ValueError("network feature observation has no events")
    times = sorted(utc_time(event["event_time_utc"]) for event in events)
    count = len(events)
    distinct_ports = len({event["network"]["resp_port"] for event in events})
    rejected = sum(event["network"]["conn_state"] == "REJ" for event in events)
    gaps = [(later - earlier).total_seconds()
            for earlier, later in zip(times, times[1:])]
    features = {
        "connection_count": count,
        "distinct_destination_port_count": distinct_ports,
        "destination_port_diversity_ratio": round(distinct_ports / count, 6),
        "rej_fraction": round(rejected / count, 6),
        "event_span_seconds": round((times[-1] - times[0]).total_seconds(), 6),
        "median_interarrival_seconds": round(median(gaps), 6) if gaps else 0.0,
    }
    if tuple(features) != FEATURE_NAMES:
        raise ValueError("network feature schema changed")
    return features

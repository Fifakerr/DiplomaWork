"""Candidate-v2 SSH features using the same source-order relation as the rule."""

import re

from ssh_auth_features import load_episode_observation as load_v1_observation
from ssh_ordered import ORDERING_POLICY_VERSION, event_time, preceding_failures


_PORT = re.compile(r"\bport (?P<port>[0-9]+) ssh2$")


def load_episode_observation(episode, *, root):
    observation = load_v1_observation(episode, root=root)
    success = next(event for event in observation["events"]
                   if event["event_type"] == "login_success")
    failures = preceding_failures(observation["events"], success)
    selected = [*failures, success]
    failure_times = [event_time(event) for event in failures]
    ports = set()
    for event in selected:
        line = int(event["raw_ref"].rsplit("#L", 1)[1])
        match = _PORT.search(observation["source_lines"][line - 1])
        if match is None:
            raise ValueError(f"SSH event lacks source port: {event['raw_ref']}")
        ports.add(int(match["port"]))
    observation["feature_values"] = {
        "failure_count_5m": len(failures),
        "failure_span_seconds": (
            (failure_times[-1] - failure_times[0]).total_seconds()
            if len(failure_times) >= 2 else 0.0
        ),
        "last_failure_gap_seconds": (
            (event_time(success) - failure_times[-1]).total_seconds()
            if failure_times else 0.0
        ),
        "distinct_connection_count_5m": len(ports),
    }
    observation["feature_evidence_ids"] = [event["event_id"] for event in selected]
    observation["ordering_policy_version"] = ORDERING_POLICY_VERSION
    return observation

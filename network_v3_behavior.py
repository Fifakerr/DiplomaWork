"""Fixed v3 network candidate for observable rejected-only port sweeps.

Training rows must come from the two complete registered development groups.
Operator intent and laboratory schedule are deliberately absent from the
feature vector and target mapping.
"""

import hashlib
import json
from collections import Counter

from network_features import FEATURE_NAMES
from network_ml import fit_candidate, score_candidate


FEATURE_SET_VERSION = "network-episode-v3-rejected-only"
TARGET_DEFINITION = "rejected_only_consecutive_port_sweep"
EXPECTED_GROUPS = frozenset({"network-dev-20261203-run01", "network-dev-20261203-run03"})
BEHAVIOR_TARGETS = {"service_traffic": 0, "mixed_traffic": 0, "port_sweep": 1}


def fit_behavior_candidate(rows):
    """Fit a fixed logistic model on all ten audited development episodes."""
    if not isinstance(rows, list) or len(rows) != 10:
        raise ValueError("v3 behavior fit requires ten development episodes")
    counts = Counter(row["group_id"] for row in rows)
    if set(counts) != EXPECTED_GROUPS or any(count != 5 for count in counts.values()):
        raise ValueError("v3 behavior fit requires five cases from each registered development group")
    if any(row.get("behavior_label") not in BEHAVIOR_TARGETS for row in rows):
        raise ValueError("missing or unsupported observable behavior label")
    if any(set(row) != {"observation_id", "group_id", "source_sha256", "features", "behavior_label"}
           for row in rows):
        raise ValueError("v3 training rows contain missing or unintended fields")
    training = [{"observation_id": row["observation_id"], "group_id": row["group_id"],
                 "source_sha256": row["source_sha256"], "features": row["features"],
                 "target": BEHAVIOR_TARGETS[row["behavior_label"]],
                 "label_provenance": "predeclared_action_and_source_audit"}
                for row in rows]
    artifact = fit_candidate(training, feature_set_version=FEATURE_SET_VERSION)
    artifact["target_definition"] = TARGET_DEFINITION
    artifact["target_classes"] = dict(BEHAVIOR_TARGETS)
    artifact["candidate_version"] = "network-behavior-v3-registered-2026-12-03"
    artifact.pop("model_id")
    canonical = json.dumps(artifact, sort_keys=True, separators=(",", ":"))
    artifact["model_id"] = "network-v3-behavior-" + hashlib.sha256(canonical.encode()).hexdigest()[:12]
    return artifact


def score_behavior_candidate(model, features):
    if (model.get("target_definition") != TARGET_DEFINITION
            or model.get("feature_names") != list(FEATURE_NAMES)
            or model.get("match_threshold") != 0.5):
        raise ValueError("v3 behavior model contract differs")
    return score_candidate(model, features, feature_set_version=FEATURE_SET_VERSION)

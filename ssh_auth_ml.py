"""Small deterministic logistic-regression candidate for SSH lab episodes.

This candidate is intentionally uncalibrated and unsuitable for operational
attack probabilities. It has no external dependencies or runtime retraining.
"""

import hashlib
import json
import math
from statistics import fmean, pstdev

from ssh_auth_features import FEATURE_NAMES


LEARNING_RATE = 0.1
STEPS = 1200
L2_COEFFICIENT = 1.0
MATCH_THRESHOLD = 0.5


def _sigmoid(value):
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    power = math.exp(value)
    return power / (1.0 + power)


def _feature_vector(values):
    if set(values) != set(FEATURE_NAMES):
        raise ValueError("feature names do not match the frozen SSH schema")
    vector = []
    for name in FEATURE_NAMES:
        value = values[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"non-numeric feature: {name}")
        value = float(value)
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"invalid feature value: {name}")
        vector.append(value)
    return vector


def fit_candidate(examples):
    """Fit on preselected development rows; labels never enter features."""
    ordered = sorted(examples, key=lambda row: row["episode_id"])
    if len({row["episode_id"] for row in ordered}) != len(ordered):
        raise ValueError("duplicate training episode")
    if len(ordered) < 2 or {row["target"] for row in ordered} != {0, 1}:
        raise ValueError("training needs both binary scenario classes")
    if any(isinstance(row["target"], bool) or row["target"] not in (0, 1)
           for row in ordered):
        raise ValueError("training targets must be 0 or 1")
    matrix = [_feature_vector(row["features"]) for row in ordered]
    means = [fmean(column) for column in zip(*matrix)]
    scales = [pstdev(column) or 1.0 for column in zip(*matrix)]
    scaled = [
        [(value - means[i]) / scales[i] for i, value in enumerate(row)]
        for row in matrix
    ]
    weights = [0.0] * len(FEATURE_NAMES)
    intercept = 0.0
    count = len(ordered)
    for _ in range(STEPS):
        errors = [
            _sigmoid(intercept + sum(w * x for w, x in zip(weights, row)))
            - example["target"]
            for row, example in zip(scaled, ordered)
        ]
        intercept -= LEARNING_RATE * sum(errors) / count
        gradients = [
            (sum(error * row[i] for error, row in zip(errors, scaled))
             + L2_COEFFICIENT * weights[i]) / count
            for i in range(len(weights))
        ]
        weights = [w - LEARNING_RATE * gradient
                   for w, gradient in zip(weights, gradients)]
    label_digest = hashlib.sha256(json.dumps(
        [(row["episode_id"], row["target"]) for row in ordered],
        separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    artifact = {
        "schema_version": 1,
        "model_family": "full_batch_logistic_regression",
        "score_type": "candidate_score_not_calibrated_probability",
        "feature_names": list(FEATURE_NAMES),
        "feature_means": means,
        "feature_scales": scales,
        "weights": weights,
        "intercept": intercept,
        "match_threshold": MATCH_THRESHOLD,
        "learning_rate": LEARNING_RATE,
        "steps": STEPS,
        "l2_coefficient": L2_COEFFICIENT,
        "training_episode_ids": [row["episode_id"] for row in ordered],
        "training_source_sha256": {
            row["episode_id"]: row["source_sha256"] for row in ordered
        },
        "training_labels_sha256": label_digest,
    }
    digest = hashlib.sha256(json.dumps(
        artifact, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    artifact["model_id"] = f"ssh-logreg-v0-{digest[:12]}"
    return artifact


def score_candidate(model, features):
    if model["feature_names"] != list(FEATURE_NAMES):
        raise ValueError("model feature schema does not match runtime features")
    vector = _feature_vector(features)
    scaled = [
        (value - model["feature_means"][i]) / model["feature_scales"][i]
        for i, value in enumerate(vector)
    ]
    return _sigmoid(model["intercept"] + sum(
        weight * value for weight, value in zip(model["weights"], scaled)
    ))

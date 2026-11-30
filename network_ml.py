"""Deterministic, uncalibrated logistic candidate for network episodes."""

import hashlib
import json
import math
from collections import Counter
from statistics import fmean, pstdev

from network_features import FEATURE_NAMES


LEARNING_RATE = 0.1
STEPS = 1200
L2_COEFFICIENT = 1.0
MATCH_THRESHOLD = 0.5
DETECTOR_ID = "network_episode_logistic_candidate"


def _sigmoid(value):
    if value >= 0:
        return 1.0 / (1.0 + math.exp(-value))
    power = math.exp(value)
    return power / (1.0 + power)


def _feature_vector(values):
    if not isinstance(values, dict) or set(values) != set(FEATURE_NAMES):
        raise ValueError("feature names do not match the frozen network schema")
    vector = []
    for name in FEATURE_NAMES:
        value = values[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"non-numeric network feature: {name}")
        number = float(value)
        if not math.isfinite(number) or number < 0:
            raise ValueError(f"invalid network feature: {name}")
        vector.append(number)
    return vector


def fit_candidate(examples, *, feature_set_version):
    """Fit only caller-selected development examples; never inspect rule output."""
    if not isinstance(feature_set_version, str) or not feature_set_version:
        raise ValueError("network feature-set version is required")
    ordered = sorted(examples, key=lambda row: row["observation_id"])
    ids = [row["observation_id"] for row in ordered]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate network training observation")
    if len(ordered) < 2 or {row["target"] for row in ordered} != {0, 1}:
        raise ValueError("network training needs both binary scenario classes")
    if any(isinstance(row["target"], bool) or row["target"] not in (0, 1)
           for row in ordered):
        raise ValueError("network training targets must be 0 or 1")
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
        weights = [weight - LEARNING_RATE * gradient
                   for weight, gradient in zip(weights, gradients)]
    label_digest = hashlib.sha256(json.dumps(
        [(row["observation_id"], row["target"]) for row in ordered],
        separators=(",", ":"),
    ).encode("utf-8")).hexdigest()
    artifact = {
        "schema_version": 1,
        "model_family": "full_batch_logistic_regression",
        "score_type": "candidate_score_not_calibrated_probability",
        "feature_names": list(FEATURE_NAMES),
        "feature_set_version": feature_set_version,
        "feature_means": means,
        "feature_scales": scales,
        "weights": weights,
        "intercept": intercept,
        "match_threshold": MATCH_THRESHOLD,
        "learning_rate": LEARNING_RATE,
        "steps": STEPS,
        "l2_coefficient": L2_COEFFICIENT,
        "training_observation_ids": ids,
        "training_group_ids": sorted({row["group_id"] for row in ordered}),
        "training_source_sha256": {
            row["observation_id"]: row["source_sha256"] for row in ordered
        },
        "training_label_provenance_counts": dict(sorted(Counter(
            row["label_provenance"] for row in ordered
        ).items())),
        "training_targets_sha256": label_digest,
    }
    digest = hashlib.sha256(json.dumps(
        artifact, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()
    artifact["model_id"] = f"network-logreg-v0-{digest[:12]}"
    return artifact


def score_candidate(model, features, *, feature_set_version):
    if model["feature_names"] != list(FEATURE_NAMES):
        raise ValueError("network model feature schema does not match runtime")
    if model["feature_set_version"] != feature_set_version:
        raise ValueError("network model feature-set version does not match runtime")
    vector = _feature_vector(features)
    scaled = [
        (value - model["feature_means"][i]) / model["feature_scales"][i]
        for i, value in enumerate(vector)
    ]
    return _sigmoid(model["intercept"] + sum(
        weight * value for weight, value in zip(model["weights"], scaled)
    ))

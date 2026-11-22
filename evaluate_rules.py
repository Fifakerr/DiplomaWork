"""Summarise rules-only findings and review status for SSH episodes."""

import json
from datetime import datetime
from pathlib import Path

from ssh_parser import parse_sshd_lines
from ssh_rule import detect_ssh_bursts
from split_policy import expected_split_for_group


PROJECT_ROOT = Path(__file__).resolve().parent
MANIFEST_PATH = PROJECT_ROOT / "tests" / "fixtures" / "episodes_manifest.json"
LABELS_PATH = PROJECT_ROOT / "tests" / "fixtures" / "scenario_labels.json"
REGISTER_PATH = PROJECT_ROOT / "tests" / "fixtures" / "evaluation_register.json"
VALID_LABELS = {"benign", "benign_unusual", "simulated_attack", "uncertain"}
VALID_SPLITS = {"development", "validation", "held_out_test"}


def _utc_time(value):
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if timestamp.utcoffset() is None:
        raise ValueError("episode bounds must include a timezone")
    return timestamp


def _register_entries(register):
    if register["schema_version"] != 1:
        raise ValueError("unsupported evaluation register schema_version")
    entries = {}
    groups = {}
    for entry in register["episodes"]:
        episode_id = entry["episode_id"]
        if episode_id in entries:
            raise ValueError(f"duplicate register episode_id: {episode_id}")
        if (
            entry["split"] not in VALID_SPLITS
            or not isinstance(entry["group_id"], str)
            or not entry["group_id"].strip()
        ):
            raise ValueError(f"invalid group or split: {episode_id}")
        group_id = entry["group_id"]
        if group_id in groups and groups[group_id] != entry["split"]:
            raise ValueError(f"capture group crosses splits: {group_id}")
        expected_split = expected_split_for_group(group_id)
        if entry["split"] != expected_split:
            raise ValueError(
                f"split does not match policy: {group_id} must be {expected_split}"
            )
        groups[group_id] = entry["split"]
        entries[episode_id] = entry
    return entries


def _review_status(entry, initial_label):
    review = entry["second_review"]
    if review is None:
        return "pending"
    if (
        not isinstance(review, dict)
        or not isinstance(review.get("label"), str)
        or review["label"] not in VALID_LABELS
        or not isinstance(review.get("reviewer_id"), str)
        or not review["reviewer_id"].strip()
        or not isinstance(review.get("basis"), str)
        or not review["basis"].strip()
        or not isinstance(review.get("reviewed_at_utc"), str)
    ):
        raise ValueError(f"invalid second review: {entry['episode_id']}")
    reviewed_at = _utc_time(review["reviewed_at_utc"])
    if reviewed_at.utcoffset().total_seconds() != 0:
        raise ValueError(f"second review time must be UTC: {entry['episode_id']}")
    return "agreed" if review["label"] == initial_label else "disputed"


def evaluate_episodes(manifest, labels, register, root=PROJECT_ROOT):
    """Replay complete episodes; labels and reviews never enter the detector."""
    if manifest["schema_version"] != 1:
        raise ValueError("unsupported episode manifest schema_version")
    entries = _register_entries(register)
    manifest_ids = {episode["episode_id"] for episode in manifest["episodes"]}
    if set(entries) != manifest_ids:
        raise ValueError("evaluation register must cover exactly the manifest episodes")

    results = []
    seen_ids = set()
    for episode in manifest["episodes"]:
        episode_id = episode["episode_id"]
        if episode_id in seen_ids:
            raise ValueError(f"duplicate episode_id: {episode_id}")
        seen_ids.add(episode_id)
        sample_kind = episode["sample_kind"]
        if sample_kind not in {"controlled_lab", "synthetic"}:
            raise ValueError(f"invalid sample_kind: {episode_id}")
        register_entry = entries[episode_id]
        if sample_kind == "synthetic" and register_entry["split"] != "development":
            raise ValueError(f"synthetic episode must stay in development: {episode_id}")

        source = episode["source"]
        lines = (root / source).read_text(encoding="utf-8").splitlines()
        events, skipped = parse_sshd_lines(
            lines,
            source=source,
            year=episode["year"],
            utc_offset=episode["utc_offset"],
        )
        if len(events) + len(skipped) != len(lines):
            raise ValueError(f"unaccounted source lines: {episode_id}")

        start = _utc_time(episode["start_utc"])
        end = _utc_time(episode["end_utc"])
        if start > end:
            raise ValueError(f"reversed episode bounds: {episode_id}")
        for event in events:
            if not start <= _utc_time(event["event_time"]) <= end:
                raise ValueError(f"event outside episode bounds: {event['event_id']}")

        findings = detect_ssh_bursts(events)
        event_ids = {event["event_id"] for event in events}
        evidence_ids = []
        for finding in findings:
            for ref in finding["evidence_event_ids"]:
                try:
                    ref_source, line_number = ref.rsplit("#L", 1)
                    valid_line = 1 <= int(line_number) <= len(lines)
                except (ValueError, TypeError) as exc:
                    raise ValueError(f"invalid evidence reference: {ref}") from exc
                if ref not in event_ids or ref_source != source or not valid_line:
                    raise ValueError(f"unresolvable evidence reference: {ref}")
                evidence_ids.append(ref)

        if episode_id not in labels:
            raise ValueError(f"missing initial scenario label: {episode_id}")
        initial_label = labels[episode_id]
        if initial_label not in VALID_LABELS:
            raise ValueError(f"invalid initial scenario label: {episode_id}")
        results.append(
            {
                "episode_id": episode_id,
                "sample_kind": sample_kind,
                "label": initial_label,
                "split": register_entry["split"],
                "review_status": _review_status(register_entry, initial_label),
                "source": source,
                "line_count": len(lines),
                "event_count": len(events),
                "skipped_count": len(skipped),
                "finding_count": len(findings),
                "evidence_event_ids": evidence_ids,
            }
        )

    return results


def main():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    labels = json.loads(LABELS_PATH.read_text(encoding="utf-8"))
    register = json.loads(REGISTER_PATH.read_text(encoding="utf-8"))
    results = evaluate_episodes(manifest, labels, register)

    print("| Episode | Sample kind | Split | Second review | Initial label | Parsed / skipped | Findings | Evidence event IDs |")
    print("|---|---|---|---|---|---:|---:|---|")
    for result in results:
        evidence = ", ".join(result["evidence_event_ids"]) or "none"
        print(
            f"| {result['episode_id']} | {result['sample_kind']} | "
            f"{result['split']} | {result['review_status']} | {result['label']} | "
            f"{result['event_count']} / {result['skipped_count']} | "
            f"{result['finding_count']} | {evidence} |"
        )
    print("\nSelected lab and synthetic checks only; these are not real-world accuracy estimates.")


if __name__ == "__main__":
    main()

"""Deterministic SSH capture-group split assignment, without detector input."""

import argparse
import hashlib
import re
from datetime import date


LEGACY_DEVELOPMENT_GROUPS = frozenset(
    {"kali-ssh-2026-11-17", "synthetic-counterexamples-2026-11-18"}
)
_NEW_GROUP_ID = re.compile(r"ssh-(?P<date>\d{8})-run\d{2}\Z")
_DECLARED_HOLDOUT_ID = re.compile(r"ssh-holdout-(?P<date>\d{8})-run\d{2}\Z")


def capture_date_for_group(group_id):
    """Return the local capture date embedded in either supported group ID."""
    if not isinstance(group_id, str):
        raise ValueError("group_id must be a string")
    match = _NEW_GROUP_ID.fullmatch(group_id) or _DECLARED_HOLDOUT_ID.fullmatch(group_id)
    if match is None:
        raise ValueError("invalid SSH capture group_id")
    capture_date = match["date"]
    try:
        date.fromisoformat(
            f"{capture_date[:4]}-{capture_date[4:6]}-{capture_date[6:8]}"
        )
    except ValueError as exc:
        raise ValueError("group_id must contain a valid capture date") from exc
    return capture_date


def expected_split_for_group(group_id):
    """Return the fixed split for an existing or newly named capture group."""
    if not isinstance(group_id, str):
        raise ValueError("group_id must be a string")
    if group_id in LEGACY_DEVELOPMENT_GROUPS:
        return "development"
    capture_date_for_group(group_id)
    if _DECLARED_HOLDOUT_ID.fullmatch(group_id):
        return "held_out_test"

    bucket = int(hashlib.sha256(group_id.encode("utf-8")).hexdigest(), 16) % 10
    if bucket <= 5:
        return "development"
    if bucket <= 7:
        return "validation"
    return "held_out_test"


def main():
    parser = argparse.ArgumentParser(
        description="Show the predeclared split for an SSH capture group"
    )
    parser.add_argument("group_id", help="ssh-YYYYMMDD-runNN or ssh-holdout-YYYYMMDD-runNN")
    args = parser.parse_args()
    try:
        split = expected_split_for_group(args.group_id)
    except ValueError as exc:
        parser.error(str(exc))
    print(f"{args.group_id}\t{split}")


if __name__ == "__main__":
    main()

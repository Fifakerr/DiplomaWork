"""Audit SSH capture receipts and prepare source-only reviewer packets.

This step never invokes a detector or uses its output to change a label.
"""

import argparse
import hashlib
import json
from datetime import datetime
from pathlib import Path

from capture_ssh_lab import sanitize_log


ROOT = Path(__file__).resolve().parent


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prepare(run, *, date="20261130", root=ROOT, write=False):
    datetime.strptime(date, "%Y%m%d")
    group_id = f"ssh-holdout-{date}-run{run:02}"
    date_text = f"{date[:4]}-{date[4:6]}-{date[6:8]}"
    plan_bytes = (root / "plans" / f"{group_id}.json").read_bytes()
    plan = json.loads(plan_bytes)
    capture_dir = root / "lab_inbox" / group_id
    receipt = json.loads((capture_dir / "capture.json").read_text(encoding="utf-8"))
    if plan["group_id"] != group_id or receipt["group_id"] != group_id:
        raise ValueError("group ID mismatch")
    if receipt["plan_sha256"] != digest(plan_bytes):
        raise ValueError("capture used a different plan")
    if receipt["capture_script_sha256"] != digest((root / "capture_ssh_lab.py").read_bytes()):
        raise ValueError("capture used a different script")
    if len(plan["episodes"]) != len(receipt["episodes"]) != 5:
        raise ValueError("incomplete SSH group")
    offset = receipt["local_utc_offset"]
    if len(offset) != 5 or offset[0] not in "+-" or not offset[1:].isdigit():
        raise ValueError("invalid guest UTC offset")
    offset = offset[:3] + ":" + offset[3:]

    manifest = {"schema_version": 1, "group_id": group_id, "split": "held_out_test", "episodes": []}
    labels = {"schema_version": 1, "group_id": group_id,
              "label_basis": "predeclared laboratory actions; independent review pending", "labels": {}}
    target_sources = {}
    packet_sections = []
    for declared, actual in zip(plan["episodes"], receipt["episodes"]):
        episode_id = declared["episode_id"]
        if (actual["episode_id"] != episode_id or actual["status"] != "complete"
                or actual["label_from_plan"] != declared["label"]):
            raise ValueError(f"incomplete or mismatched episode: {episode_id}")
        raw = (capture_dir / actual["raw_file"]).read_bytes()
        clean = (capture_dir / actual["sanitised_file"]).read_bytes()
        if digest(raw) != actual["raw_sha256"] or digest(clean) != actual["sanitised_sha256"]:
            raise ValueError(f"source hash mismatch: {episode_id}")
        expected_clean = sanitize_log(
            raw, host=receipt["host"], host_alias=plan["host_alias"],
            user=declared["user"], user_alias=declared["user_alias"],
        )
        if clean != expected_clean or not actual["journal_stable"]:
            raise ValueError(f"sanitisation or journal stability failed: {episode_id}")
        raw_lines = raw.decode("utf-8").splitlines()
        failures = sum(f"Failed password for {declared['user']} from 127.0.0.1" in line for line in raw_lines)
        successes = sum(f"Accepted password for {declared['user']} from 127.0.0.1" in line for line in raw_lines)
        if (failures != declared["wrong_passwords"] or successes != 1
                or failures != actual["observed_password_failures"]
                or successes != actual["observed_password_successes"]):
            raise ValueError(f"SSH event counts differ: {episode_id}")
        source_rel = f"tests/fixtures/{episode_id}.log"
        target_sources[root / source_rel] = clean
        manifest["episodes"].append({
            "episode_id": episode_id, "sample_kind": "controlled_lab",
            "source": source_rel, "source_sha256": digest(clean),
            "year": int(date[:4]), "utc_offset": offset,
            "start_utc": actual["action_start_utc"], "end_utc": actual["action_end_utc"],
        })
        labels["labels"][episode_id] = declared["label"]
        packet_sections.append(
            f"\n## Case {episode_id}\n\nOperator record: {declared['action_note']}\n\n"
            f"Recorded action interval: `{actual['action_start_utc']}` through "
            f"`{actual['action_end_utc']}`. Sanitised source SHA-256: `{digest(clean)}`.\n\n"
            "```text"
        )
        packet_sections.extend(f"L{index}: {line}" for index, line in enumerate(clean.decode("utf-8").splitlines(), 1))
        packet_sections.append("```\n")
    packet = (
        f"# Independent review packet: SSH hold-out {run:02}\n\n"
        "Give the reviewer only this packet. It contains operator records and pseudonymised SSH journal "
        "lines, without construction labels or detector outputs. Each L-number refers to the line "
        "in that case's committed source. The journal corroborates attempts but cannot establish "
        "authorisation; use the operator record for that context.\n\n"
        "For each case return one label from `benign`, `benign_unusual`, `simulated_attack`, "
        "or `uncertain`; a short basis; reviewer ID; and UTC completion time.\n"
        + "\n".join(packet_sections) + "\n"
    )
    if write:
        targets = {
            **target_sources,
            root / "tests/fixtures" / f"ssh_holdout_{date_text}_run{run:02}_episodes.json": (json.dumps(manifest, indent=2) + "\n").encode(),
            root / "tests/fixtures" / f"ssh_holdout_{date_text}_run{run:02}_scenario_labels.json": (json.dumps(labels, indent=2) + "\n").encode(),
            root / "docs" / f"SSH_HOLDOUT_RUN{run:02}_REVIEW_PACKET_{date_text}.md": packet.encode(),
        }
        if any(path.exists() for path in targets):
            raise FileExistsError("a prepared SSH source or packet already exists")
        for path, data in targets.items():
            path.write_bytes(data)
    return {"group_id": group_id, "episodes": len(manifest["episodes"]), "written": write}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", type=int, choices=(1, 2), required=True)
    parser.add_argument("--date", default="20261130", help="UTC capture date YYYYMMDD")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    print(json.dumps(prepare(args.run, date=args.date, write=args.write), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Verify registered v3 development receipts and source hashes before replay.

This reads capture files only. It never runs a detector, reads reviewer labels,
or changes the registered plan and schedules.
"""

import argparse
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path


ROOT = Path(__file__).resolve().parent
FREEZE = ROOT / "plans/v3_dev_precapture_freeze_2026-12-03.json"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def utc(value):
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    require(result.utcoffset() == timedelta(0), "source time must specify UTC")
    return result


def audit_group(group_dir, plan, freeze):
    group = plan["group_id"]
    receipt_name = "capture.json" if group.startswith("ssh-") else "capture_receipt.json"
    receipt = json.loads((group_dir / receipt_name).read_text(encoding="utf-8"))
    require(receipt["group_id"] == group and receipt["split"] == "development", f"{group}: receipt identity")
    require(receipt["plan_sha256"] == freeze["sha256"][f"plans/{group}.json"], f"{group}: plan hash")
    require(digest(group_dir / "plan.json") == receipt["plan_sha256"], f"{group}: captured plan differs")
    runner = "capture_ssh_v3.py" if group.startswith("ssh-") else "capture_network_v3.py"
    require(receipt["capture_script_sha256"] == freeze["sha256"][runner], f"{group}: runner hash")
    expected = plan["episodes"]
    observed = receipt["episodes"]
    require(len(observed) == len(expected) == 5, f"{group}: episode count")
    key = "episode_id" if group.startswith("ssh-") else "case_id"
    require([row[key] for row in observed] == [row[key] for row in expected], f"{group}: episode IDs/order")
    slots = None
    if group.startswith("ssh-"):
        slots = json.loads((group_dir / "slots.json").read_text(encoding="utf-8"))["slots"]
    previous_end = None
    for index, (planned, actual) in enumerate(zip(expected, observed)):
        case = planned[key]
        require(actual["status"] == "complete", f"{case}: incomplete")
        window = slots[index] if slots is not None else planned
        started = utc(actual["action_start_utc"] if slots is not None else actual["start_utc"])
        ended = utc(actual["action_end_utc"] if slots is not None else actual["end_utc"])
        require(utc(window["start_utc"]) <= started <= ended < utc(window["end_utc"]),
                f"{case}: outside registered UTC slot")
        if previous_end is not None:
            minimum_gap = 301 if slots is not None else 35
            require((started - previous_end).total_seconds() >= minimum_gap,
                    f"{case}: insufficient inter-case gap")
        previous_end = ended
        if group.startswith("ssh-"):
            require(len(actual["wrong_exit_codes"]) == planned["wrong_passwords"], f"{case}: attempt count")
            require(actual["observed_password_failures"] == planned["wrong_passwords"]
                    and actual["observed_password_successes"] == 1, f"{case}: journal event counts")
            require(actual["journal_stable"] is True, f"{case}: journal changed")
            for name_key, hash_key in (("raw_file", "raw_sha256"), ("sanitised_file", "sanitised_sha256")):
                path = group_dir / actual[name_key]
                require(path.is_file() and digest(path) == actual[hash_key], f"{case}: {name_key} hash")
            require(len((group_dir / actual["raw_file"]).read_bytes().splitlines()) == actual["raw_line_count"],
                    f"{case}: raw line count")
        else:
            require(actual["attempts"] == planned["count"], f"{case}: connection count")
            if planned["kind"] == "rejected":
                require(actual["refused"] == planned["count"], f"{case}: refused count")
            elif planned["kind"] == "mixed":
                require(actual["refused"] == 6, f"{case}: mixed refused count")
    if group.startswith("ssh-"):
        require(receipt["slots_sha256"] == freeze["sha256"][f"plans/{group}.slots.json"],
                f"{group}: slot hash")
        require(digest(group_dir / "slots.json") == receipt["slots_sha256"],
                f"{group}: captured slots differ")
        require(receipt["local_utc_offset"] == "-0500", f"{group}: unexpected Kali UTC offset")
    else:
        pcap = group_dir / receipt["pcap_file"]
        require(pcap.is_file() and pcap.stat().st_size == receipt["pcap_size_bytes"]
                and digest(pcap) == receipt["pcap_sha256"], f"{group}: PCAP hash or size")
        stderr = receipt.get("tcpdump_stderr", "")
        require("0 packets dropped by kernel" in stderr, f"{group}: capture loss unknown or nonzero")
    return {"group_id": group, "cases": len(observed), "source_verified": True}


def audit(source_root, groups=None, freeze_path=FREEZE):
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    for name, expected in freeze["sha256"].items():
        require(digest(ROOT / name) == expected, f"registered file changed: {name}")
    selected = tuple(groups) if groups is not None else tuple(freeze["group_ids"])
    require(selected and len(selected) == len(set(selected)), "group selection is empty or duplicated")
    require(set(selected) <= set(freeze["group_ids"]), "group selection is not registered")
    rows = []
    for group in selected:
        plan = json.loads((ROOT / "plans" / f"{group}.json").read_text(encoding="utf-8"))
        rows.append(audit_group(source_root / group, plan, freeze))
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, default=ROOT / "lab_inbox")
    parser.add_argument("--freeze", type=Path, default=FREEZE,
                        help="Registered pre-capture freeze (default: original v3 development freeze)")
    parser.add_argument("--group", action="append", dest="groups",
                        help="Audit a registered group; repeat for multiple groups (default: all)")
    args = parser.parse_args(argv)
    for row in audit(args.source_root, groups=args.groups, freeze_path=args.freeze):
        print(f"{row['group_id']}: {row['cases']} cases; source hashes verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Capture preregistered v3 SSH episodes in Kali without running detectors.

The existing capture helpers remain frozen. This runner adds fixed UTC slots so
laboratory context can be recorded before actions and checked after capture.
"""

import argparse
import getpass
import hashlib
import json
import os
import secrets
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from capture_ssh_lab import (_iso_utc, _journal, _ssh_attempt, _sudo,
                             action_timing_error, sanitize_log, validate_plan)


MIN_GAP_SECONDS = 301


def utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("slot must specify UTC")
    return parsed


def validate_slots(plan, slots):
    validate_plan(plan)
    if set(slots) != {"schema_version", "group_id", "prepared_at_utc", "slots"}:
        raise ValueError("invalid SSH slot file")
    if slots["schema_version"] != 1 or slots["group_id"] != plan["group_id"]:
        raise ValueError("SSH slots belong to another plan")
    if utc(slots["prepared_at_utc"]) != utc(plan["prepared_at_utc"]):
        raise ValueError("SSH slots have a different preparation time")
    rows = slots["slots"]
    if not isinstance(rows, list) or len(rows) != len(plan["episodes"]):
        raise ValueError("SSH slots and episodes differ")
    previous_end = None
    for episode, row in zip(plan["episodes"], rows):
        if set(row) != {"episode_id", "start_utc", "end_utc"} or row["episode_id"] != episode["episode_id"]:
            raise ValueError("SSH slot order differs from plan")
        start, end = utc(row["start_utc"]), utc(row["end_utc"])
        if not utc(plan["prepared_at_utc"]) < start < end or end - start > timedelta(minutes=4):
            raise ValueError("SSH slot is broad, empty, or retrospective")
        if previous_end is not None and start - previous_end < timedelta(seconds=MIN_GAP_SECONDS):
            raise ValueError("SSH slots need a 301-second clear gap")
        previous_end = end
    return rows


def _save(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def capture(plan, plan_bytes, slots, slots_bytes, output_root, *, start_ssh=False):
    if os.name != "posix":
        raise RuntimeError("live SSH capture must run in Kali")
    rows = validate_slots(plan, slots)
    local_now = datetime.now().astimezone()
    if local_now.strftime("%Y%m%d") != plan["group_id"].split("-")[1]:
        raise ValueError("SSH group date differs from Kali local date")
    if utc(plan["prepared_at_utc"]) >= datetime.now(timezone.utc):
        raise ValueError("plan must precede capture")
    root = output_root.resolve()
    if any((parent / ".git").exists() for parent in (root, *root.parents)):
        raise ValueError("raw capture must be outside Git")
    group_dir = root / plan["group_id"]
    if group_dir.exists():
        raise FileExistsError(group_dir)
    if datetime.now(timezone.utc) >= utc(rows[0]["end_utc"]):
        raise RuntimeError("first SSH slot has already expired")
    active = subprocess.run(["systemctl", "is-active", "--quiet", "ssh"], check=False).returncode == 0
    if not active and not start_ssh:
        raise RuntimeError("ssh inactive; use --start-ssh")
    sudo_password = getpass.getpass("Kali sudo password (not saved): ")
    user_passwords = {user: getpass.getpass(f"SSH password for {user} (not saved): ")
                      for user in dict.fromkeys(ep["user"] for ep in plan["episodes"])}
    if not all(user_passwords.values()):
        raise ValueError("SSH password missing")
    group_dir.mkdir(parents=True)
    (group_dir / "plan.json").write_bytes(plan_bytes)
    (group_dir / "slots.json").write_bytes(slots_bytes)
    receipt = {
        "schema_version": 1, "group_id": plan["group_id"], "split": plan["split"],
        "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(),
        "slots_sha256": hashlib.sha256(slots_bytes).hexdigest(),
        "capture_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "host": socket.gethostname(), "local_utc_offset": local_now.strftime("%z"),
        "source": "journalctl -u ssh --no-pager -o short", "episodes": [],
    }
    receipt_path = group_dir / "capture.json"
    _save(receipt_path, receipt)
    started_service = False
    try:
        if not active:
            _sudo(sudo_password, ["systemctl", "start", "ssh"])
            started_service = True
        previous_end = None
        for episode, slot in zip(plan["episodes"], rows):
            slot_start, slot_end = utc(slot["start_utc"]), utc(slot["end_utc"])
            remaining = (slot_start - datetime.now(timezone.utc)).total_seconds()
            if remaining > 0:
                print(f"Waiting {remaining:.0f}s for {episode['episode_id']}", flush=True)
                time.sleep(remaining)
            started = datetime.now().astimezone()
            if not slot_start <= started.astimezone(timezone.utc) < slot_end:
                raise RuntimeError(f"SSH slot missed: {episode['episode_id']}")
            if previous_end is not None and (started.astimezone(timezone.utc) - previous_end).total_seconds() < MIN_GAP_SECONDS:
                raise RuntimeError("actual SSH gap is under 301 seconds")
            record = {"episode_id": episode["episode_id"], "action_start_utc": _iso_utc(started),
                      "wrong_exit_codes": []}
            error = None
            try:
                wrong = secrets.token_urlsafe(20)
                while wrong == user_passwords[episode["user"]]:
                    wrong = secrets.token_urlsafe(20)
                for _ in range(episode["wrong_passwords"]):
                    code = _ssh_attempt(episode["user"], wrong)
                    record["wrong_exit_codes"].append(code)
                    if code != 255:
                        raise RuntimeError(f"wrong-password SSH exit {code}")
                code = _ssh_attempt(episode["user"], user_passwords[episode["user"]])
                record["success_exit_code"] = code
                if code != 0:
                    raise RuntimeError(f"correct-password SSH exit {code}")
            except Exception as exc:
                error = str(exc)
            ended = datetime.now().astimezone()
            previous_end = ended.astimezone(timezone.utc)
            record["action_end_utc"] = _iso_utc(ended)
            if not slot_start <= previous_end < slot_end:
                error = error or "action ended outside registered UTC slot"
            timing = action_timing_error(started, ended,
                                         group_date=plan["group_id"].split("-")[1],
                                         utc_offset=receipt["local_utc_offset"])
            if timing:
                error = error or timing
            time.sleep(3)
            interval_start, interval_end = started - timedelta(seconds=1), datetime.now().astimezone() + timedelta(seconds=1)
            raw = _journal(sudo_password, interval_start, interval_end)
            time.sleep(1)
            second = _journal(sudo_password, interval_start, interval_end)
            stable = raw == second
            raw = second
            if not stable:
                time.sleep(1)
                third = _journal(sudo_password, interval_start, interval_end)
                stable, raw = raw == third, third
            raw_file, clean_file = f"{episode['episode_id']}.raw.log", f"{episode['episode_id']}.log"
            (group_dir / raw_file).write_bytes(raw)
            record.update({"capture_start_utc": _iso_utc(interval_start), "capture_end_utc": _iso_utc(interval_end),
                           "raw_file": raw_file, "raw_sha256": hashlib.sha256(raw).hexdigest(),
                           "raw_line_count": len(raw.splitlines()), "journal_stable": stable})
            try:
                clean = sanitize_log(raw, host=receipt["host"], host_alias=plan["host_alias"],
                                     user=episode["user"], user_alias=episode["user_alias"])
                (group_dir / clean_file).write_bytes(clean)
                record["sanitised_file"] = clean_file
                record["sanitised_sha256"] = hashlib.sha256(clean).hexdigest()
                lines = raw.decode("utf-8").splitlines()
                failures = sum(f"Failed password for {episode['user']} from 127.0.0.1" in line for line in lines)
                successes = sum(f"Accepted password for {episode['user']} from 127.0.0.1" in line for line in lines)
                record["observed_password_failures"] = failures
                record["observed_password_successes"] = successes
                if failures != episode["wrong_passwords"] or successes != 1:
                    error = error or "journal counts differ from plan"
            except (ValueError, UnicodeError) as exc:
                error = error or str(exc)
            record["status"] = "complete" if not error and stable else "needs_review"
            if error:
                record["error"] = error
            receipt["episodes"].append(record)
            _save(receipt_path, receipt)
            print(f"{episode['episode_id']}: {record['status']}", flush=True)
            if record["status"] != "complete":
                raise RuntimeError("SSH capture needs review; source retained")
    finally:
        if started_service:
            _sudo(sudo_password, ["systemctl", "stop", "ssh"])
    return receipt_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--slots", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, default=Path.home() / "ssh-capture-raw")
    parser.add_argument("--start-ssh", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    plan_bytes, slots_bytes = args.plan.read_bytes(), args.slots.read_bytes()
    plan, slots = json.loads(plan_bytes), json.loads(slots_bytes)
    validate_slots(plan, slots)
    if args.dry_run:
        print(f"{plan['group_id']}: {len(plan['episodes'])} SSH episodes; slots valid")
        return 0
    capture(plan, plan_bytes, slots, slots_bytes, args.output_root, start_ssh=args.start_ssh)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

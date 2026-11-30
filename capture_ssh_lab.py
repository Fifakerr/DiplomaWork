"""Run a pre-registered, localhost-only SSH capture inside an authorised Linux lab.

The script captures evidence but never runs the detector or assigns labels from
its output. Run it on the SSH server host, not on the Windows host.
"""

import argparse
import errno
import getpass
import hashlib
import json
import os
import re
import select
import secrets
import signal
import socket
import subprocess
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from split_policy import capture_date_for_group, expected_split_for_group


MIN_GAP_SECONDS = 301
MAX_ACTION_SECONDS = 240
_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_SAFE_ALIAS = re.compile(r"[A-Za-z][A-Za-z0-9_-]*\Z")
_LABELS = {"benign", "benign_unusual", "simulated_attack", "uncertain"}


def _utc(value):
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError("prepared_at_utc must specify UTC")
    return parsed


def validate_plan(plan):
    """Check declared actions without contacting Kali or inspecting detector output."""
    if not isinstance(plan, dict):
        raise ValueError("plan must be an object")
    if set(plan) != {
        "schema_version", "group_id", "split", "prepared_at_utc",
        "host_alias", "episodes",
    }:
        raise ValueError("plan has missing or unsupported fields")
    if plan.get("schema_version") != 1:
        raise ValueError("unsupported plan schema_version")
    group = plan.get("group_id")
    capture_date_for_group(group)
    expected = expected_split_for_group(group)
    if plan.get("split") != expected:
        raise ValueError(f"{group} must be assigned to {expected}")
    if not isinstance(plan.get("prepared_at_utc"), str):
        raise ValueError("prepared_at_utc is required")
    _utc(plan["prepared_at_utc"])
    alias = plan.get("host_alias")
    if not isinstance(alias, str) or not _SAFE_ALIAS.fullmatch(alias):
        raise ValueError("invalid host_alias")
    episodes = plan.get("episodes")
    if not isinstance(episodes, list) or not episodes:
        raise ValueError("plan requires at least one episode")
    seen_ids = set()
    user_aliases = {}
    for episode in episodes:
        if not isinstance(episode, dict):
            raise ValueError("each episode must be an object")
        if set(episode) != {
            "episode_id", "user", "user_alias", "wrong_passwords",
            "label", "action_note",
        }:
            raise ValueError("episode has missing or unsupported fields")
        episode_id = episode.get("episode_id")
        if not isinstance(episode_id, str) or not _SAFE_NAME.fullmatch(episode_id):
            raise ValueError("invalid episode_id")
        if episode_id in seen_ids:
            raise ValueError("duplicate episode_id")
        seen_ids.add(episode_id)
        user = episode.get("user")
        user_alias = episode.get("user_alias")
        if not isinstance(user, str) or not _SAFE_ALIAS.fullmatch(user):
            raise ValueError(f"invalid user: {episode_id}")
        if not isinstance(user_alias, str) or not _SAFE_ALIAS.fullmatch(user_alias):
            raise ValueError(f"invalid user_alias: {episode_id}")
        if user_alias == user:
            raise ValueError(f"user_alias must differ from user: {episode_id}")
        if user in user_aliases and user_aliases[user] != user_alias:
            raise ValueError(f"one user has multiple aliases: {user}")
        if user_alias in user_aliases.values() and user not in user_aliases:
            raise ValueError(f"alias reused for different users: {user_alias}")
        user_aliases[user] = user_alias
        failures = episode.get("wrong_passwords")
        if isinstance(failures, bool) or not isinstance(failures, int) or not 0 <= failures <= 5:
            raise ValueError(f"wrong_passwords must be 0..5: {episode_id}")
        if episode.get("label") not in _LABELS:
            raise ValueError(f"invalid scenario label: {episode_id}")
        if not isinstance(episode.get("action_note"), str) or not episode["action_note"].strip():
            raise ValueError(f"missing action_note: {episode_id}")
    return expected


def sanitize_log(raw, *, host, host_alias, user, user_alias):
    """Pseudonymise a captured source while preserving a byte-exact reverse map."""
    host_token = f" {host} ".encode("utf-8")
    host_replacement = f" {host_alias} ".encode("utf-8")
    user_token = user.encode("utf-8")
    user_replacement = user_alias.encode("utf-8")
    if not host_token.strip() or host_token not in raw or user_token not in raw:
        raise ValueError("expected host or user is absent from the raw journal")
    if host_replacement in raw or user_replacement in raw:
        raise ValueError("pseudonym collides with source text")
    clean = raw.replace(host_token, host_replacement).replace(user_token, user_replacement)
    restored = clean.replace(user_replacement, user_token).replace(host_replacement, host_token)
    if restored != raw or len(clean.splitlines()) != len(raw.splitlines()):
        raise ValueError("sanitisation failed the reverse or line-count check")
    return clean


def _ssh_attempt(user, password):
    """Return the exit status of one password-only SSH connection to localhost."""
    import pty  # POSIX only; dry-run and plan validation also work on Windows.

    args = [
        "ssh", "-o", "PubkeyAuthentication=no",
        "-o", "PreferredAuthentications=password",
        "-o", "NumberOfPasswordPrompts=1",
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=8",
        "-o", "LogLevel=ERROR",
        f"{user}@127.0.0.1", "true",
    ]
    child, terminal = pty.fork()
    if child == 0:
        os.execvp("ssh", args)
    prompted = False
    reaped = False
    recent = b""
    deadline = time.monotonic() + 30
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([terminal], [], [], remaining)[0]:
                raise RuntimeError("SSH password prompt or completion timed out")
            try:
                chunk = os.read(terminal, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            recent = (recent + chunk)[-256:]
            if not prompted and b"password:" in recent.lower():
                os.write(terminal, password.encode("utf-8") + b"\r")
                prompted = True
                recent = b""
        _, status = os.waitpid(child, 0)
        reaped = True
    finally:
        if not reaped:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                pass
            os.waitpid(child, 0)
        os.close(terminal)
    if not prompted:
        raise RuntimeError("SSH did not request password authentication")
    return os.waitstatus_to_exitcode(status)


def _sudo(password, command):
    result = subprocess.run(
        ["sudo", "-S", "-p", "", *command],
        input=(password + "\n").encode("utf-8"),
        capture_output=True,
        check=False,
        timeout=30,
    )
    if result.returncode:
        raise RuntimeError(f"sudo command failed ({result.returncode}): {command[0]}")
    return result.stdout


def _journal(password, start, end):
    return _sudo(
        password,
        [
            "journalctl", "-u", "ssh",
            "--since", start.strftime("%Y-%m-%d %H:%M:%S"),
            "--until", end.strftime("%Y-%m-%d %H:%M:%S"),
            "--no-pager", "-o", "short",
        ],
    )


def _iso_utc(value):
    return value.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def action_timing_error(start, end, *, group_date, utc_offset):
    """Reject an SSH sequence that cannot be one bounded local-day episode."""
    if start.strftime("%Y%m%d") != group_date or end.strftime("%Y%m%d") != group_date:
        return "action crossed the capture group's local date"
    if start.strftime("%z") != utc_offset or end.strftime("%z") != utc_offset:
        return "guest UTC offset changed during action"
    elapsed = (end.astimezone(timezone.utc) - start.astimezone(timezone.utc)).total_seconds()
    if elapsed < 0 or elapsed > MAX_ACTION_SECONDS:
        return f"action duration {elapsed:.0f}s is outside 0..{MAX_ACTION_SECONDS}s"
    return None


def _write_receipt(path, receipt):
    path.write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def capture(plan, *, plan_bytes, output_root, start_ssh=False, previous_receipt=None,
            sudo_password=None, user_passwords=None):
    if os.name != "posix":
        raise RuntimeError("live capture must run inside Linux/Kali")
    local_now = datetime.now().astimezone()
    group_date = capture_date_for_group(plan["group_id"])
    if group_date != local_now.strftime("%Y%m%d"):
        raise ValueError("group_id date must equal the guest's local capture date")
    if _utc(plan["prepared_at_utc"]) >= datetime.now(timezone.utc):
        raise ValueError("plan must be prepared before capture")
    resolved_root = output_root.resolve()
    if any((parent / ".git").exists() for parent in (resolved_root, *resolved_root.parents)):
        raise ValueError("raw output directory must be outside a Git repository")
    group_dir = output_root / plan["group_id"]
    if group_dir.exists():
        raise FileExistsError(f"capture directory already exists: {group_dir}")
    service_active = subprocess.run(
        ["systemctl", "is-active", "--quiet", "ssh"], check=False
    ).returncode == 0
    if not service_active and not start_ssh:
        raise RuntimeError("ssh is inactive; rerun with --start-ssh")
    last_end = None
    if previous_receipt is not None:
        prior = json.loads(previous_receipt.read_text(encoding="utf-8"))
        if prior.get("group_id") == plan["group_id"] or not prior.get("episodes"):
            raise ValueError("previous receipt must describe another completed group")
        last = prior["episodes"][-1]
        if last.get("status") != "complete":
            raise ValueError("previous receipt's last episode is incomplete")
        last_end = datetime.fromisoformat(last["action_end_utc"].replace("Z", "+00:00"))

    if sudo_password is None:
        sudo_password = getpass.getpass("Kali sudo password (not saved): ")
    if user_passwords is None:
        user_passwords = {
            user: getpass.getpass(f"SSH password for {user} (not saved): ")
            for user in dict.fromkeys(ep["user"] for ep in plan["episodes"])
        }
    if not all(user_passwords.get(ep["user"]) for ep in plan["episodes"]):
        raise ValueError("password missing for a planned SSH user")
    group_dir.mkdir(parents=True, exist_ok=False)
    (group_dir / "plan.json").write_bytes(plan_bytes)
    receipt = {
        "group_id": plan["group_id"],
        "split": plan["split"],
        "plan_sha256": hashlib.sha256(plan_bytes).hexdigest(),
        "capture_script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "source": "journalctl -u ssh --no-pager -o short",
        "host": socket.gethostname(),
        "local_utc_offset": local_now.strftime("%z"),
        "episodes": [],
    }
    receipt_path = group_dir / "capture.json"
    _write_receipt(receipt_path, receipt)

    started_service = False
    try:
        if not service_active:
            _sudo(sudo_password, ["systemctl", "start", "ssh"])
            started_service = True
        if last_end is not None:
            remaining = MIN_GAP_SECONDS - (datetime.now(timezone.utc) - last_end).total_seconds()
            if remaining > 0:
                print(f"Waiting {remaining:.0f}s after previous group", flush=True)
                time.sleep(remaining)
        previous_end = None
        for episode in plan["episodes"]:
            now_local = datetime.now().astimezone()
            if now_local.strftime("%Y%m%d") != group_date:
                raise RuntimeError("guest local date changed during capture")
            if now_local.strftime("%z") != receipt["local_utc_offset"]:
                raise RuntimeError("guest UTC offset changed during capture")
            if previous_end is not None:
                remaining = MIN_GAP_SECONDS - (time.monotonic() - previous_end)
                if remaining > 0:
                    print(f"Waiting {remaining:.0f}s before {episode['episode_id']}", flush=True)
                    time.sleep(remaining)
            started = datetime.now().astimezone()
            record = {
                "episode_id": episode["episode_id"],
                "label_from_plan": episode["label"],
                "action_note_from_plan": episode["action_note"],
                "action_start_utc": _iso_utc(started),
                "wrong_exit_codes": [],
            }
            error = None
            try:
                wrong = secrets.token_urlsafe(20)
                while wrong == user_passwords[episode["user"]]:
                    wrong = secrets.token_urlsafe(20)
                for _ in range(episode["wrong_passwords"]):
                    code = _ssh_attempt(episode["user"], wrong)
                    record["wrong_exit_codes"].append(code)
                    if code != 255:
                        raise RuntimeError(f"wrong-password SSH exited {code}, expected 255")
                    timing_error = action_timing_error(
                        started, datetime.now().astimezone(),
                        group_date=group_date,
                        utc_offset=receipt["local_utc_offset"],
                    )
                    if timing_error:
                        raise RuntimeError(timing_error)
                code = _ssh_attempt(episode["user"], user_passwords[episode["user"]])
                record["success_exit_code"] = code
                if code != 0:
                    raise RuntimeError(f"correct-password SSH exited {code}, expected 0")
            except Exception as exc:
                error = str(exc)
            action_end = datetime.now().astimezone()
            previous_end = time.monotonic()
            record["action_end_utc"] = _iso_utc(action_end)
            timing_error = action_timing_error(
                started, action_end, group_date=group_date,
                utc_offset=receipt["local_utc_offset"],
            )
            if timing_error:
                error = error or timing_error
            time.sleep(3)
            interval_start = started - timedelta(seconds=1)
            interval_end = datetime.now().astimezone() + timedelta(seconds=1)
            raw = _journal(sudo_password, interval_start, interval_end)
            time.sleep(1)
            second = _journal(sudo_password, interval_start, interval_end)
            stable = raw == second
            raw = second
            if not stable:
                time.sleep(1)
                third = _journal(sudo_password, interval_start, interval_end)
                stable = raw == third
                raw = third
            raw_name = f"{episode['episode_id']}.raw.log"
            clean_name = f"{episode['episode_id']}.log"
            (group_dir / raw_name).write_bytes(raw)
            record.update({
                "capture_start_utc": _iso_utc(interval_start),
                "capture_end_utc": _iso_utc(interval_end),
                "raw_file": raw_name,
                "raw_sha256": hashlib.sha256(raw).hexdigest(),
                "raw_line_count": len(raw.splitlines()),
                "journal_stable": stable,
            })
            try:
                clean = sanitize_log(
                    raw,
                    host=receipt["host"],
                    host_alias=plan["host_alias"],
                    user=episode["user"],
                    user_alias=episode["user_alias"],
                )
                (group_dir / clean_name).write_bytes(clean)
                record["sanitised_file"] = clean_name
                record["sanitised_sha256"] = hashlib.sha256(clean).hexdigest()
                lines = raw.decode("utf-8").splitlines()
                failures = sum(
                    f"Failed password for {episode['user']} from 127.0.0.1" in line
                    for line in lines
                )
                successes = sum(
                    f"Accepted password for {episode['user']} from 127.0.0.1" in line
                    for line in lines
                )
                record["observed_password_failures"] = failures
                record["observed_password_successes"] = successes
                if failures != episode["wrong_passwords"] or successes != 1:
                    error = error or "journal event counts do not match the action plan"
            except (ValueError, UnicodeError) as exc:
                error = error or str(exc)
            record["status"] = "complete" if error is None and stable else "needs_review"
            if error:
                record["error"] = error
            receipt["episodes"].append(record)
            _write_receipt(receipt_path, receipt)
            print(f"{episode['episode_id']}: {record['status']}", flush=True)
            if record["status"] != "complete":
                raise RuntimeError("capture needs review; raw evidence was retained")
    finally:
        if started_service:
            _sudo(sudo_password, ["systemctl", "stop", "ssh"])
    return receipt_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, default=Path.home() / "ssh-capture-raw")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--start-ssh", action="store_true")
    parser.add_argument("--previous-receipt", type=Path)
    args = parser.parse_args(argv)
    plan_bytes = args.plan.read_bytes()
    plan = json.loads(plan_bytes.decode("utf-8"))
    split = validate_plan(plan)
    if args.dry_run:
        print(f"{plan['group_id']} -> {split}; {len(plan['episodes'])} declared episodes")
        for episode in plan["episodes"]:
            print(f"{episode['episode_id']}: {episode['wrong_passwords']} wrong, then success")
        print("Dry run: no SSH connection, service change, or file written.")
        return 0
    path = capture(
        plan, plan_bytes=plan_bytes, output_root=args.output_dir,
        start_ssh=args.start_ssh, previous_receipt=args.previous_receipt,
    )
    print(f"Capture receipt: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

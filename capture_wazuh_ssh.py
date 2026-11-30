"""Capture a label-free Wazuh logtest baseline for registered SSH episodes.

Each source is replayed in a new logtest session. The committed snapshot keeps
only rule metadata and source-line references; scenario labels are never read.
"""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parent
SOURCE_MAP = ROOT / "demo/ssh_first_prototype/source_map.json"
DEFAULT_OUTPUT = ROOT / "demo/wazuh_ssh_baseline/logtest_snapshot.json"
PHASE_ONE = re.compile(r"(?m)^\*\*Phase 1: Completed pre-decoding\.\s*$")


def _field(block, field):
    match = re.search(rf"(?m)^[ \t]*{re.escape(field)}: '(.*)'\s*$", block)
    return match.group(1) if match else None


def parse_logtest_report(report, source_lines, source_id):
    """Fail if logtest omits, adds, reorders, or changes any source line."""
    version = re.search(r"Starting wazuh-logtest v([0-9.]+)", report)
    if not version:
        raise ValueError("missing Wazuh logtest version")
    blocks = PHASE_ONE.split(report)[1:]
    if len(blocks) != len(source_lines):
        raise ValueError(f"logtest returned {len(blocks)} blocks for {len(source_lines)} lines")
    records = []
    for number, (block, expected_line) in enumerate(zip(blocks, source_lines), 1):
        if _field(block, "full event") != expected_line:
            raise ValueError(f"logtest source line mismatch at {source_id}#L{number}")
        phase_two = block.split("**Phase 2: Completed decoding.", 1)
        phase_three = block.split("**Phase 3: Completed filtering (rules).", 1)
        decoder = _field(phase_two[1].split("**Phase 3:", 1)[0], "name") if len(phase_two) == 2 else None
        rules = phase_three[1] if len(phase_three) == 2 else ""
        rule_id = _field(rules, "id")
        level = _field(rules, "level")
        description = _field(rules, "description")
        alert = "**Alert to be generated." in block
        if (rule_id is None) != (level is None) or (rule_id is None) != (description is None):
            raise ValueError(f"incomplete Wazuh rule at {source_id}#L{number}")
        if alert and rule_id is None:
            raise ValueError(f"alert without rule at {source_id}#L{number}")
        records.append({
            "raw_ref": f"{source_id}#L{number}",
            "decoder": decoder,
            "rule_id": rule_id,
            "rule_level": int(level) if level is not None else None,
            "rule_description": description,
            "alert_generated": alert,
        })
    return version.group(1), records


def _source_bytes(root, mapping):
    fixtures = (root / "tests/fixtures").resolve()
    path = (root / mapping["source"]).resolve()
    if not path.is_relative_to(fixtures) or not path.is_file():
        raise ValueError(f"source outside fixtures: {mapping['source']}")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != mapping["source_sha256"]:
        raise ValueError(f"source hash differs: {mapping['source']}")
    lines = raw.decode("utf-8").splitlines()
    if len(lines) != mapping["line_count"]:
        raise ValueError(f"source line count differs: {mapping['source']}")
    return raw, lines


def capture(args, root=ROOT):
    root = Path(root).resolve()
    source_map = json.loads((root / "demo/ssh_first_prototype/source_map.json").read_text(encoding="utf-8"))
    if source_map["schema_version"] != 1 or len(source_map["sources"]) != 15:
        raise ValueError("expected the frozen 15-episode SSH source map")
    if len({item["observation_id"] for item in source_map["sources"]}) != 15:
        raise ValueError("duplicate SSH observation")
    ssh = [
        args.ssh_exe, "-i", str(args.ssh_key), "-p", str(args.port),
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={args.known_hosts}",
        "-o", "BatchMode=yes",
        f"{args.user}@{args.host}", "sudo /var/ossec/bin/wazuh-logtest",
    ]
    observations = []
    version = None
    if args.raw_dir:
        args.raw_dir.mkdir(parents=True, exist_ok=True)
    for mapping in source_map["sources"]:
        raw, lines = _source_bytes(root, mapping)
        result = subprocess.run(ssh, input=raw, capture_output=True, timeout=args.timeout)
        report_bytes = result.stderr + result.stdout
        report = report_bytes.decode("utf-8", errors="replace")
        if result.returncode:
            raise RuntimeError(f"logtest failed for {mapping['episode_id']}: {report[-800:]}")
        current_version, records = parse_logtest_report(report, lines, mapping["source_id"])
        if version is not None and version != current_version:
            raise ValueError("Wazuh version changed during capture")
        version = current_version
        if args.raw_dir:
            (args.raw_dir / f"{mapping['episode_id']}.txt").write_bytes(report_bytes)
        observations.append({
            "observation_id": mapping["observation_id"],
            "source_id": mapping["source_id"],
            "source_sha256": mapping["source_sha256"],
            "line_count": len(lines),
            "logtest_output_sha256": hashlib.sha256(report_bytes).hexdigest(),
            "records": records,
        })
        print(f"{mapping['episode_id']}: {len(records)} source lines, {sum(x['alert_generated'] for x in records)} Wazuh alerts")
    snapshot = {
        "schema_version": 1,
        "method": "wazuh-logtest; separate session per episode; original source lines in file order",
        "wazuh_version": version,
        "captured_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "observations": observations,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Snapshot: {args.output}")
    return snapshot


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh-key", type=Path, required=True)
    parser.add_argument("--known-hosts", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2223)
    parser.add_argument("--user", default="ubuntu")
    parser.add_argument("--ssh-exe", default="ssh.exe")
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--raw-dir", type=Path)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args(argv)
    capture(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

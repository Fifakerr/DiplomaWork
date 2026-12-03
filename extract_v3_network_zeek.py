"""Extract raw Zeek 9.0.1 JSON conn.log from registered v3 development PCAPs.

This is source conversion only. No rule, model, scenario label, or reviewer
result is read. PCAP hashes are checked against the capture receipts first.
"""

import argparse
import hashlib
import json
import os
import subprocess
from pathlib import Path


GROUPS = ("network-dev-20261203-run01", "network-dev-20261203-run02",
          "network-dev-20261203-run03")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inbox", type=Path, default=Path("/media/sf_DiplomaInbox"))
    parser.add_argument("--work-root", type=Path, default=Path.home() / "zeek-v3-development-raw")
    parser.add_argument("--zeek-prefix", type=Path,
                        default=Path.home() / "zeek-offline-20261127/package/opt/zeek")
    parser.add_argument("--group", action="append", choices=GROUPS, dest="groups",
                        help="Extract one registered group; repeat for multiple groups (default: both)")
    args = parser.parse_args(argv)
    selected = tuple(args.groups) if args.groups is not None else GROUPS[:2]
    if len(selected) != len(set(selected)):
        raise ValueError("duplicate network group selection")
    zeek = args.zeek_prefix / "bin/zeek"
    if not zeek.is_file():
        raise FileNotFoundError(zeek)
    env = os.environ.copy()
    env["ZEEKPATH"] = ":".join(str(path) for path in (
        args.zeek_prefix / "share/zeek",
        args.zeek_prefix / "share/zeek/builtin-plugins",
    ))
    env["ZEEK_PLUGIN_PATH"] = str(args.zeek_prefix / "lib/zeek/plugins")
    version = subprocess.run([str(zeek), "--version"], capture_output=True, text=True, check=True, env=env)
    version_text = (version.stdout or version.stderr).strip()
    if "9.0.1" not in version_text:
        raise RuntimeError(f"expected Zeek 9.0.1, got {version_text}")
    print(version_text, flush=True)
    for group in selected:
        group_dir = args.inbox / group
        receipt = json.loads((group_dir / "capture_receipt.json").read_text(encoding="utf-8"))
        if receipt["group_id"] != group or receipt["split"] != "development":
            raise ValueError(f"{group}: receipt identity differs")
        pcap = group_dir / receipt["pcap_file"]
        if sha256(pcap) != receipt["pcap_sha256"]:
            raise ValueError(f"{group}: PCAP hash differs")
        work = args.work_root / group
        if work.exists():
            raise FileExistsError(work)
        work.mkdir(parents=True)
        command = [str(zeek), "-C", "-r", str(pcap.resolve()), "LogAscii::use_json=T"]
        subprocess.run(command, cwd=work, check=True, capture_output=True, text=True, env=env)
        source = work / "conn.log"
        data = source.read_bytes()
        if not data or not data.lstrip().startswith(b"{"):
            raise ValueError(f"{group}: Zeek did not produce JSON conn.log")
        target = group_dir / "zeek-conn.raw.jsonl"
        if target.exists():
            raise FileExistsError(target)
        target.write_bytes(data)
        print(f"{group}: {len(data.splitlines())} rows; SHA-256 {hashlib.sha256(data).hexdigest()}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

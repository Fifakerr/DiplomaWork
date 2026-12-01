"""Convert two captured loopback PCAPs to raw Zeek JSON conn.log sources.

This is source extraction only; it does not invoke the detection rule or ML.
"""

import argparse
import hashlib
import os
import re
import subprocess
from pathlib import Path


GROUPS = (
    "network-holdout-20261130-run01",
    "network-holdout-20261130-run02",
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inbox", type=Path, default=Path("/media/sf_DiplomaInbox"))
    parser.add_argument("--work-root", type=Path, default=Path.home() / "zeek-holdout-raw")
    parser.add_argument(
        "--zeek-prefix", type=Path,
        default=Path.home() / "zeek-offline-20261127/package/opt/zeek",
    )
    parser.add_argument("--group", action="append",
                        help="repeat for selected network-holdout-YYYYMMDD-runNN groups")
    args = parser.parse_args(argv)
    zeek = args.zeek_prefix / "bin/zeek"
    if not zeek.is_file():
        raise FileNotFoundError(f"extracted Zeek binary is absent: {zeek}")
    env = os.environ.copy()
    env["ZEEKPATH"] = ":".join(str(path) for path in (
        args.zeek_prefix / "share/zeek",
        args.zeek_prefix / "share/zeek/builtin-plugins",
    ))
    env["ZEEK_PLUGIN_PATH"] = str(args.zeek_prefix / "lib/zeek/plugins")
    version = subprocess.run([str(zeek), "--version"], capture_output=True, text=True, check=True, env=env)
    version_text = (version.stdout or version.stderr).strip()
    if "9.0.1" not in version_text:
        raise RuntimeError(f"expected the frozen Zeek 9.0.1, found {version_text}")
    print(version_text, flush=True)
    groups = args.group or GROUPS
    if len(groups) != len(set(groups)) or any(
        re.fullmatch(r"network-holdout-\d{8}-run\d{2}", group) is None
        for group in groups
    ):
        raise ValueError("invalid or duplicate network group")
    for group_id in groups:
        pcap = (args.inbox / group_id / "loopback-network.pcap").resolve()
        if not pcap.is_file():
            raise FileNotFoundError(pcap)
        work = args.work_root / group_id
        if work.exists():
            raise FileExistsError(work)
        work.mkdir(parents=True)
        command = [str(zeek), "-C", "-r", str(pcap), "LogAscii::use_json=T"]
        subprocess.run(command, cwd=work, check=True, capture_output=True, text=True, env=env)
        source = work / "conn.log"
        data = source.read_bytes()
        if not data or not data.lstrip().startswith(b"{"):
            raise ValueError(f"Zeek did not write JSON conn.log for {group_id}")
        target = args.inbox / group_id / "zeek-conn.raw.jsonl"
        if target.exists():
            raise FileExistsError(target)
        target.write_bytes(data)
        print(f"{group_id}: {len(data.splitlines())} rows; SHA-256 {hashlib.sha256(data).hexdigest()}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

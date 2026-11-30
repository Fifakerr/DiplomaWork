"""Convert two captured loopback PCAPs to raw Zeek JSON conn.log sources.

This is source extraction only; it does not invoke the detection rule or ML.
"""

import argparse
import hashlib
import shutil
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
    args = parser.parse_args(argv)
    zeek = shutil.which("zeek") or "/opt/zeek/bin/zeek"
    if not Path(zeek).is_file():
        raise RuntimeError("Zeek is not installed in this guest")
    version = subprocess.run([zeek, "--version"], capture_output=True, text=True, check=True)
    print((version.stdout or version.stderr).strip(), flush=True)
    for group_id in GROUPS:
        pcap = (args.inbox / group_id / "loopback-network.pcap").resolve()
        if not pcap.is_file():
            raise FileNotFoundError(pcap)
        work = args.work_root / group_id
        if work.exists():
            raise FileExistsError(work)
        work.mkdir(parents=True)
        command = [zeek, "-C", "-r", str(pcap), "LogAscii::use_json=T"]
        subprocess.run(command, cwd=work, check=True, capture_output=True, text=True)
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

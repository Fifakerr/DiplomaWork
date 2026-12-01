"""Create the exact three-file reviewer archive after source packets are frozen."""

import argparse
import hashlib
from pathlib import Path
from zipfile import ZIP_STORED, ZipFile, ZipInfo


ROOT = Path(__file__).resolve().parent
MEMBERS = (
    "docs/V2_CHALLENGE_REVIEW_COVER_2026-12-01.md",
    "docs/SSH_HOLDOUT_RUN01_REVIEW_PACKET_2026-12-01.md",
    "docs/NETWORK_HOLDOUT_RUN01_REVIEW_PACKET_2026-12-01.md",
)


def package(root=ROOT, output=None):
    root = Path(root).resolve()
    output = Path(output) if output is not None else root / "lab_inbox/v2-challenge-review-2026-12-01.zip"
    if output.exists():
        raise FileExistsError(output)
    data = []
    for name in MEMBERS:
        path = root / name
        if not path.is_file():
            raise FileNotFoundError(path)
        data.append((name, path.read_bytes()))
    output.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(output, "x", compression=ZIP_STORED) as archive:
        for name, body in data:
            info = ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = ZIP_STORED
            archive.writestr(info, body)
    with ZipFile(output) as archive:
        if archive.namelist() != list(MEMBERS):
            raise ValueError("review archive includes unexpected files")
    return hashlib.sha256(output.read_bytes()).hexdigest()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    print(f"Review archive SHA-256: {package(output=args.output)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Run the two committed SSH hold-out plans with one pair of secret prompts."""

import argparse
import getpass
import json
from pathlib import Path

from capture_ssh_lab import capture, validate_plan


ROOT = Path(__file__).resolve().parent
PLAN_NAMES = (
    "ssh-holdout-20261130-run01.json",
    "ssh-holdout-20261130-run02.json",
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=Path.home() / "ssh-capture-raw")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    plans = []
    for name in PLAN_NAMES:
        plan_bytes = (ROOT / "plans" / name).read_bytes()
        plan = json.loads(plan_bytes.decode("utf-8"))
        validate_plan(plan)
        plans.append((plan, plan_bytes))
    if args.dry_run:
        for plan, _ in plans:
            print(f"{plan['group_id']}: {len(plan['episodes'])} planned episodes")
        return 0
    sudo_password = getpass.getpass("Kali sudo password (memory only): ")
    ssh_password = getpass.getpass("SSH password for kali (memory only): ")
    previous_receipt = None
    for plan, plan_bytes in plans:
        previous_receipt = capture(
            plan, plan_bytes=plan_bytes, output_root=args.output_root,
            start_ssh=True, previous_receipt=previous_receipt,
            sudo_password=sudo_password, user_passwords={"kali": ssh_password},
        )
        print(f"Completed group {plan['group_id']}: {previous_receipt}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

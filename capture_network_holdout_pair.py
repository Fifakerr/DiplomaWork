"""Run the two committed loopback network hold-out plans in Kali."""

import argparse
import json
from pathlib import Path

from capture_network_holdout import capture, validate_plan


ROOT = Path(__file__).resolve().parent
PLAN_NAMES = (
    "network-holdout-20261130-run01.json",
    "network-holdout-20261130-run02.json",
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, default=Path("/home/kali/network-capture-raw"))
    parser.add_argument("--owner", default="kali")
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
    previous_receipt = None
    for plan, plan_bytes in plans:
        previous_receipt = capture(
            plan, plan_bytes, args.output_root, args.owner, previous_receipt
        )
        print(f"Completed group {plan['group_id']}: {previous_receipt}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

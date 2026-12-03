"""Check the v3 registration before any laboratory action or detector replay."""

import hashlib
import json
import unittest
from pathlib import Path

from capture_network_v3 import validate_plan as validate_network_plan
from capture_ssh_v3 import utc, validate_slots
from network_context_policy import validate_approval
from ssh_context_policy import validate_record


ROOT = Path(__file__).resolve().parents[1]
PLANS = ROOT / "plans"


def read(name):
    return json.loads((PLANS / name).read_text(encoding="utf-8"))


class V3PrecaptureTests(unittest.TestCase):
    def test_ssh_groups_and_exact_slots(self):
        seen = set()
        for run in (1, 2):
            group = f"ssh-20261203-run{run:02}"
            plan = read(f"{group}.json")
            slots = read(f"{group}.slots.json")
            self.assertEqual("development", plan["split"])
            self.assertEqual(5, len(validate_slots(plan, slots)))
            ids = {row["episode_id"] for row in plan["episodes"]}
            self.assertFalse(seen & ids)
            seen |= ids
        self.assertEqual(10, len(seen))
        self.assertEqual({2, 3, 4}, {row["wrong_passwords"] for run in (1, 2)
                         for row in read(f"ssh-20261203-run{run:02}.json")["episodes"]
                         if row["label"] == "simulated_attack"})

    def test_ssh_schedule_only_covers_authorised_exercises(self):
        schedule = read("v3_ssh_lab_schedule_2026-12-03.json")
        records = schedule["records"]
        self.assertEqual(4, len(records))
        ids = set()
        plans = [read(f"ssh-20261203-run{run:02}.json") for run in (1, 2)]
        slots = [read(f"ssh-20261203-run{run:02}.slots.json") for run in (1, 2)]
        for record in records:
            validate_record(record)
            self.assertLessEqual(utc(schedule["prepared_at_utc"]), utc(record["recorded_at_utc"]))
            self.assertNotIn(record["context_id"], ids)
            ids.add(record["context_id"])
            matching = [(episode, slot) for plan, group_slots in zip(plans, slots)
                        for episode, slot in zip(plan["episodes"], group_slots["slots"])
                        if record["valid_from_utc"] == slot["start_utc"]
                        and record["valid_until_utc"] == slot["end_utc"]]
            self.assertEqual(1, len(matching))
            episode, _ = matching[0]
            self.assertEqual("benign_unusual", episode["label"])
            self.assertEqual(episode["wrong_passwords"], record["max_password_failures"])
        self.assertEqual({2, 3, 4}, {record["max_password_failures"] for record in records})

    def test_network_groups_behavior_target_and_schedule(self):
        plans = [read(f"network-dev-20261203-run{run:02}.json") for run in (1, 2)]
        seen = set()
        for plan in plans:
            self.assertEqual("20261203", validate_network_plan(plan))
            self.assertEqual("development", plan["split"])
            ids = {row["case_id"] for row in plan["episodes"]}
            self.assertFalse(seen & ids)
            seen |= ids
        self.assertEqual(10, len(seen))
        episodes = [row for plan in plans for row in plan["episodes"]]
        self.assertEqual({"service_traffic", "mixed_traffic", "port_sweep"},
                         {row["behavior_label"] for row in episodes})
        self.assertTrue({6, 7, 8, 9} <= {row["count"] for row in episodes})
        self.assertEqual(4, sum(row["intent_label"] == "simulated_attack" for row in episodes))
        schedule = read("v3_network_lab_schedule_2026-12-03.json")
        self.assertEqual(4, len(schedule["approvals"]))
        for approval in schedule["approvals"]:
            validate_approval(approval)
            self.assertLess(utc(schedule["prepared_at_utc"]), utc(approval["valid_from_utc"]))
            matching = [row for row in episodes
                        if approval["port_low"] == row["start_port"]
                        and approval["port_high"] == row["start_port"] + row["count"] - 1
                        and approval["valid_from_utc"] == row["start_utc"]
                        and approval["valid_until_utc"] == row["end_utc"]]
            self.assertEqual(1, len(matching))
            self.assertEqual("benign_unusual", matching[0]["intent_label"])

    def test_capture_hashes_and_plans_are_frozen(self):
        manifest = json.loads((PLANS / "v3_dev_precapture_freeze_2026-12-03.json").read_text())
        self.assertEqual("development", manifest["split"])
        for name, expected in manifest["sha256"].items():
            self.assertEqual(expected, hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), name)


if __name__ == "__main__":
    unittest.main()

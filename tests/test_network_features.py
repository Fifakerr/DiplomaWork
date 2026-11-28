import json
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from extract_network_features import ROOT, build_feature_dataset
from network_features import FEATURE_NAMES, extract_network_features


BASE = datetime(2026, 11, 29, tzinfo=timezone.utc)


def event(second, port, state):
    return {
        "event_time_utc": (BASE + timedelta(seconds=second)).isoformat(),
        "network": {"resp_port": port, "conn_state": state},
    }


class NetworkFeatureTests(unittest.TestCase):
    def test_features_use_timestamps_ports_and_states_without_source_order(self):
        events = [event(4.4, 82, "REJ"), event(0, 80, "SF"),
                  event(0.4, 81, "REJ"), event(0.2, 81, "REJ")]
        self.assertEqual({
            "connection_count": 4,
            "distinct_destination_port_count": 3,
            "destination_port_diversity_ratio": 0.75,
            "rej_fraction": 0.75,
            "event_span_seconds": 4.4,
            "median_interarrival_seconds": 0.2,
        }, extract_network_features(events))
        self.assertEqual(tuple(extract_network_features(events)), FEATURE_NAMES)
        with self.assertRaises(ValueError):
            extract_network_features([])

    def test_committed_groups_produce_eight_resolvable_label_free_records(self):
        dataset = build_feature_dataset()
        self.assertEqual([3, 5], [len(group["observations"])
                                  for group in dataset["groups"]])
        self.assertEqual({"development_engineering_only"},
                         {group["split"] for group in dataset["groups"]})
        self.assertEqual([57, 84], [group["source_line_count"]
                                    for group in dataset["groups"]])
        for group in dataset["groups"]:
            self.assertEqual([], group["skipped_raw_refs"])
            self.assertEqual([], group["unassigned_event_ids"])
            source_rows = (ROOT / group["source"]).read_text(encoding="utf-8").splitlines()
            for record in group["observations"]:
                self.assertEqual(tuple(record["features"]), FEATURE_NAMES)
                self.assertEqual(record["features"]["connection_count"],
                                 len(record["evidence_event_ids"]))
                for ref in record["evidence_event_ids"]:
                    number = int(ref.rsplit("#L", 1)[1])
                    self.assertLessEqual(number, len(source_rows))
                    self.assertEqual("tcp", json.loads(source_rows[number - 1])["proto"])
        records = {record["observation_id"]: record["features"]
                   for group in dataset["groups"] for record in group["observations"]}
        self.assertEqual(1, records["ND01-A"]["distinct_destination_port_count"])
        self.assertEqual(10, records["ND02-B"]["distinct_destination_port_count"])
        self.assertGreater(records["ND02-B"]["median_interarrival_seconds"], 4)
        self.assertLess(records["ND02-C"]["median_interarrival_seconds"], 1)
        self.assertNotIn("simulated_attack", json.dumps(dataset))
        self.assertNotIn("benign_unusual", json.dumps(dataset))
        self.assertNotIn("matched", json.dumps(dataset))
        self.assertNotIn("no_match", json.dumps(dataset))

    def test_only_manifest_and_raw_source_are_required(self):
        manifest_name = "network_nd02_episodes_2026-11-27.json"
        source_name = "network_nd02_zeek_conn_2026-11-27.jsonl"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture_dir = root / "tests/fixtures"
            fixture_dir.mkdir(parents=True)
            for name in (manifest_name, source_name):
                shutil.copyfile(ROOT / "tests/fixtures" / name, fixture_dir / name)
            result = build_feature_dataset([fixture_dir / manifest_name], root=root)
            self.assertEqual(5, len(result["groups"][0]["observations"]))
            with (fixture_dir / source_name).open("ab") as stream:
                stream.write(b"\n")
            with self.assertRaisesRegex(ValueError, "source hash differs"):
                build_feature_dataset([fixture_dir / manifest_name], root=root)
            shutil.copyfile(ROOT / "tests/fixtures" / source_name,
                            fixture_dir / source_name)
            manifest = json.loads((fixture_dir / manifest_name).read_text(encoding="utf-8"))
            manifest["episodes"][0]["label"] = "benign"
            (fixture_dir / manifest_name).write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "episode fields are invalid"):
                build_feature_dataset([fixture_dir / manifest_name], root=root)

    def test_nd03_features_require_explicit_validation_manifest(self):
        manifest = ROOT / "tests/fixtures/network_nd03_episodes_2026-11-28.json"
        dataset = build_feature_dataset([manifest])
        self.assertEqual(1, len(dataset["groups"]))
        group = dataset["groups"][0]
        self.assertEqual("validation", group["split"])
        self.assertEqual(71, group["source_line_count"])
        self.assertEqual(6, len(group["observations"]))
        self.assertEqual([], group["skipped_raw_refs"])
        self.assertEqual([], group["unassigned_event_ids"])
        records = {row["observation_id"]: row["features"]
                   for row in group["observations"]}
        self.assertEqual(2, records["ND03-A"]["distinct_destination_port_count"])
        self.assertEqual(8, records["ND03-B"]["distinct_destination_port_count"])
        self.assertEqual(7, records["ND03-F"]["distinct_destination_port_count"])
        self.assertLess(abs(records["ND03-C"]["median_interarrival_seconds"]
                            - records["ND03-D"]["median_interarrival_seconds"]), 0.01)
        self.assertNotIn("simulated_attack", json.dumps(dataset))
        self.assertNotIn("benign_unusual", json.dumps(dataset))
        self.assertEqual([3, 5], [len(item["observations"])
                                  for item in build_feature_dataset()["groups"]])


if __name__ == "__main__":
    unittest.main()

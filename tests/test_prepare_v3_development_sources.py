"""Check source packaging against a synthetic Zeek capture receipt."""

import json
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from prepare_v3_development_sources import ROOT, prepare_network


GROUP = "network-dev-20261203-run02"


def source_rows(plan):
    rows, receipt_rows = [], []
    for episode in plan["episodes"]:
        start = datetime.fromisoformat(episode["start_utc"].replace("Z", "+00:00")) + timedelta(seconds=1)
        ports = []
        if episode["kind"] == "mixed":
            ports = [episode["start_port"] + i % 2 for i in range(24)]
            ports += list(range(episode["start_port"] + 10, episode["start_port"] + 16))
        elif episode["kind"] == "service":
            ports = [episode["start_port"] + i % 2 for i in range(episode["count"])]
        else:
            ports = list(range(episode["start_port"], episode["start_port"] + episode["count"]))
        for index, port in enumerate(ports):
            rows.append({"ts": (start + timedelta(seconds=index)).timestamp(),
                         "uid": f"uid-{episode['case_id']}-{index}",
                         "proto": "tcp", "id.orig_h": "127.0.0.1",
                         "id.resp_h": "127.0.0.1", "id.orig_p": 40000 + index,
                         "id.resp_p": port, "conn_state": "SF" if episode["kind"] == "service"
                         or episode["kind"] == "mixed" and index < 24 else "REJ",
                         "missed_bytes": 0})
        receipt_rows.append({"case_id": episode["case_id"],
                             "start_utc": start.isoformat().replace("+00:00", "Z"),
                             "end_utc": (start + timedelta(seconds=len(ports))).isoformat().replace("+00:00", "Z"),
                             "destination_ports": list(dict.fromkeys(ports))})
    return rows, receipt_rows


class V3NetworkSourcePreparationTests(unittest.TestCase):
    def test_mixed_and_sweep_rows_are_separate_and_unassigned_rows_fail(self):
        plan = json.loads((ROOT / "plans" / f"{GROUP}.json").read_text())
        rows, receipts = source_rows(plan)
        with tempfile.TemporaryDirectory() as directory:
            source_root = Path(directory)
            capture_dir = source_root / GROUP
            capture_dir.mkdir()
            (capture_dir / "capture_receipt.json").write_text(json.dumps({
                "episodes": receipts, "pcap_sha256": "a" * 64,
            }), encoding="utf-8")
            source = capture_dir / "zeek-conn.raw.jsonl"
            source.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
            targets = prepare_network(GROUP, source_root)
            manifest = json.loads(targets[ROOT / f"tests/fixtures/{GROUP}-episodes.json"])
            labels = json.loads(targets[ROOT / f"tests/fixtures/{GROUP}-construction-labels.json"])
            self.assertEqual(5, len(manifest["episodes"]))
            self.assertEqual("mixed_traffic", labels["behavior_labels"]["V3ND2-A"])
            self.assertEqual("port_sweep", labels["behavior_labels"]["V3ND2-E"])
            self.assertNotIn("behavior_labels", json.dumps(manifest))
            extra = dict(rows[-1], uid="extra", ts=rows[-1]["ts"] + 120)
            source.write_text(source.read_text() + json.dumps(extra) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "unassigned"):
                prepare_network(GROUP, source_root)


if __name__ == "__main__":
    unittest.main()

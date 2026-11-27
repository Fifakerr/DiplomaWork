import json
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from join_ssh_zeek import join_auth_to_zeek, read_zeek_connections


class ZeekJoinTests(unittest.TestCase):
    def test_committed_zeek_links_agree_with_pcap_links(self):
        fixtures = Path(__file__).resolve().parent / "fixtures"
        zeek_lines = (fixtures / "zeek_ssh_conn_2026-11-24.jsonl").read_text().splitlines()
        for case in ("benign", "attack"):
            zeek_join = json.loads(
                (fixtures / f"ssh_zeek_join_{case}_2026-11-24.json").read_text()
            )
            pcap_join = json.loads(
                (fixtures / f"ssh_network_join_{case}_2026-11-24.json").read_text()
            )
            pcap_by_auth = {item["auth_ref"]: item for item in pcap_join["matches"]}
            self.assertEqual(len(zeek_join["matches"]), len(pcap_by_auth))
            for item in zeek_join["matches"]:
                self.assertEqual("matched", item["status"])
                pcap = pcap_by_auth[item["auth_ref"]]
                self.assertEqual("matched", pcap["status"])
                self.assertEqual(pcap["source_port"], item["source_port"])
                line_number = int(item["zeek_ref"].rsplit("#L", 1)[1])
                row = json.loads(zeek_lines[line_number - 1])
                self.assertEqual(item["zeek_uid"], row["uid"])
                self.assertEqual(item["source_port"], row["id.orig_p"])
                zeek_start = datetime.fromisoformat(
                    item["connection_start_utc"].replace("Z", "+00:00")
                )
                pcap_start = datetime.fromisoformat(
                    pcap["pcap_start_utc"].replace("Z", "+00:00")
                )
                self.assertLess(abs((zeek_start - pcap_start).total_seconds()), 0.001)

    def test_match_uses_ports_and_time_not_log_line_order(self):
        rows = [
            {"ts": 1002.0, "duration": 1.0, "uid": "later", "proto": "tcp",
             "id.orig_h": "127.0.0.1", "id.orig_p": 60002,
             "id.resp_h": "127.0.0.1", "id.resp_p": 22},
            {"ts": 1000.0, "duration": 1.0, "uid": "earlier", "proto": "tcp",
             "id.orig_h": "127.0.0.1", "id.orig_p": 60001,
             "id.resp_h": "127.0.0.1", "id.resp_p": 22},
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "conn.log"
            path.write_text("\n".join(json.dumps(row) for row in rows) + "\n")
            connections, skipped = read_zeek_connections(path, source_ref="conn.log")
        self.assertEqual([], skipped)
        event = {
            "raw_ref": "auth.log#L3",
            "event_time": datetime.fromtimestamp(1000, timezone.utc).isoformat(),
            "event_type": "password_failure",
            "source_ip": "127.0.0.1",
            "source_port": 60001,
        }
        match = join_auth_to_zeek([event], connections)[0]
        self.assertEqual("matched", match["status"])
        self.assertEqual("conn.log#L2", match["zeek_ref"])

    def test_ambiguous_and_missing_links_are_explicit(self):
        base = {"source_ip": "127.0.0.1", "source_port": 60001,
                "destination_ip": "127.0.0.1", "destination_port": 22,
                "start_epoch": 1000.0, "end_epoch": 1002.0}
        connections = [dict(base, raw_ref="conn.log#L1", uid="a"),
                       dict(base, raw_ref="conn.log#L2", uid="b")]
        event = {"raw_ref": "auth.log#L1", "event_time": "1970-01-01T00:16:41Z",
                 "event_type": "login_success", "source_ip": "127.0.0.1",
                 "source_port": 60001}
        self.assertEqual("ambiguous", join_auth_to_zeek([event], connections)[0]["status"])
        self.assertEqual("missing", join_auth_to_zeek(
            [dict(event, source_port=60003)], connections)[0]["status"])


if __name__ == "__main__":
    unittest.main()

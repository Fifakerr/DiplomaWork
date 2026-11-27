import json
import unittest
from datetime import datetime, timedelta, timezone

from network_rule import detect_port_sweep
from network_zeek import parse_conn_jsonl


BASE = datetime(2026, 11, 27, 12, 0, tzinfo=timezone.utc)


def event(number, second, port, *, origin="127.0.0.1", responder="127.0.0.1"):
    return {
        "event_id": f"SRC#L{number}",
        "event_time_utc": (BASE + timedelta(seconds=second)).isoformat(),
        "network": {"orig_ip": origin, "resp_ip": responder, "resp_port": port},
    }


class NetworkRuleTests(unittest.TestCase):
    def test_many_connections_to_one_service_do_not_match(self):
        self.assertIsNone(detect_port_sweep([
            event(index, index / 10, 8000) for index in range(1, 26)
        ]))

    def test_eight_ports_in_thirty_seconds_match_with_source_refs(self):
        events = [event(index, index * 4, 28000 + index)
                  for index in range(1, 9)]
        finding = detect_port_sweep(events)
        self.assertEqual(8, finding["distinct_destination_port_count"])
        self.assertEqual([item["event_id"] for item in events],
                         finding["evidence_event_ids"])
        self.assertIsNone(detect_port_sweep([
            event(index, index * 5, 28000 + index) for index in range(1, 9)
        ]))

    def test_origin_and_responder_groups_do_not_mix(self):
        events = [event(index, index, 28000 + index,
                        origin="127.0.0.1" if index < 5 else "127.0.0.2")
                  for index in range(1, 9)]
        self.assertIsNone(detect_port_sweep(events))
        events = [event(index, index, 28000 + index,
                        responder="127.0.0.1" if index < 5 else "127.0.0.2")
                  for index in range(1, 9)]
        self.assertIsNone(detect_port_sweep(events))

    def test_zeek_parser_keeps_source_lines_and_reports_bad_rows(self):
        good = {
            "ts": BASE.timestamp(), "uid": "C1", "proto": "tcp",
            "id.orig_h": "127.0.0.1", "id.orig_p": 40000,
            "id.resp_h": "127.0.0.1", "id.resp_p": 8000,
            "conn_state": "SF",
        }
        non_tcp = dict(good, proto="udp")
        bad_port = dict(good, **{"id.resp_p": 70000})
        lines = "\n".join(map(json.dumps, (good, non_tcp, bad_port)))
        events, skipped = parse_conn_jsonl(lines, source_id="NETSRC-1")
        self.assertEqual(["NETSRC-1#L1"], [item["event_id"] for item in events])
        self.assertEqual(["NETSRC-1#L2", "NETSRC-1#L3"],
                         [item["raw_ref"] for item in skipped])
        self.assertEqual(["non_tcp", "ValueError"],
                         [item["reason"] for item in skipped])


if __name__ == "__main__":
    unittest.main()

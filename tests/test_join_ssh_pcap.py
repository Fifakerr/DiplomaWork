import unittest
from datetime import datetime, timezone

from join_ssh_pcap import connections_from_tshark, join_auth_to_connections


class SshPcapJoinTests(unittest.TestCase):
    def test_tshark_boolean_flags_and_unique_source_port_match(self):
        fields = (
            "1\t1000.100000\t127.0.0.1\t51234\t127.0.0.1\t22\t0\tTrue\tFalse\n"
            "2\t1000.200000\t127.0.0.1\t22\t127.0.0.1\t51234\t0\tTrue\tTrue\n"
            "3\t1001.100000\t127.0.0.1\t51234\t127.0.0.1\t22\t0\tFalse\tTrue\n"
        )
        connections = connections_from_tshark(fields)
        self.assertEqual(1, len(connections))
        event = {
            "raw_ref": "auth.log#L3",
            "event_time": datetime.fromtimestamp(1001, timezone.utc).isoformat(),
            "event_type": "ssh_failure",
            "source_ip": "127.0.0.1",
            "source_port": 51234,
        }
        match = join_auth_to_connections([event], connections, pcap_ref="lo.pcap")[0]
        self.assertEqual("matched", match["status"])
        self.assertEqual("auth.log#L3", match["auth_ref"])
        self.assertEqual("lo.pcap#F1", match["pcap_syn_ref"])

        wrong_port = dict(event, source_port=51235)
        missing = join_auth_to_connections([wrong_port], connections, pcap_ref="lo.pcap")[0]
        self.assertEqual("missing", missing["status"])

    def test_reused_port_with_overlapping_streams_is_ambiguous(self):
        fields = (
            "1\t1000.0\t127.0.0.1\t51234\t127.0.0.1\t22\t0\t1\t0\n"
            "2\t1002.0\t127.0.0.1\t22\t127.0.0.1\t51234\t0\t0\t1\n"
            "3\t1000.5\t127.0.0.1\t51234\t127.0.0.1\t22\t1\t1\t0\n"
            "4\t1002.5\t127.0.0.1\t22\t127.0.0.1\t51234\t1\t0\t1\n"
        )
        event = {
            "raw_ref": "auth.log#L3",
            "event_time": datetime.fromtimestamp(1001, timezone.utc).isoformat(),
            "event_type": "ssh_failure",
            "source_ip": "127.0.0.1",
            "source_port": 51234,
        }
        match = join_auth_to_connections(
            [event], connections_from_tshark(fields), pcap_ref="lo.pcap"
        )[0]
        self.assertEqual("ambiguous", match["status"])
        self.assertEqual([0, 1], match["candidate_streams"])


if __name__ == "__main__":
    unittest.main()

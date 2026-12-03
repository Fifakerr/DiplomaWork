"""Check network v3 behavior/context separation with resolvable evidence."""

import unittest

from network_features import FEATURE_NAMES
from network_v3_behavior import FEATURE_SET_VERSION, TARGET_DEFINITION
from network_v3_candidate import build_v3_network_finding


def model():
    return {"model_id": "synthetic-network-v3", "target_definition": TARGET_DEFINITION,
            "feature_names": list(FEATURE_NAMES), "feature_set_version": FEATURE_SET_VERSION,
            "match_threshold": 0.5, "feature_means": [0.0] * 6,
            "feature_scales": [1.0] * 6, "weights": [0.0] * 6,
            "intercept": -2.0}


def events():
    return [{"event_id": f"NET#L{i+1}", "event_time_utc": f"2026-12-03T14:27:{i:02}Z",
             "network": {"orig_ip": "127.0.0.1", "resp_ip": "127.0.0.1",
                         "orig_port": 40000 + i, "resp_port": 33100 + i,
                         "conn_state": "REJ"}}
            for i in range(8)]


def approval():
    return {"schema_version": 1, "context_id": "CTX-1", "source_ref": "lab-schedule:CTX-1",
            "approved_by": "project-lab-operator", "valid_from_utc": "2026-12-03T14:27:00Z",
            "valid_until_utc": "2026-12-03T14:28:00Z", "orig_ip": "127.0.0.1",
            "resp_ip": "127.0.0.1", "port_low": 33100, "port_high": 33107}


class NetworkV3CandidateTests(unittest.TestCase):
    def build(self, approvals=()):
        return build_v3_network_finding("OBS-N", events(), model(), approvals,
                                        window_start_utc="2026-12-03T14:27:00Z",
                                        window_end_utc="2026-12-03T14:28:00Z")

    def test_scheduled_and_unscheduled_keep_same_behavior(self):
        scheduled = self.build([approval()])
        unknown = self.build()
        self.assertEqual(scheduled["rule"], unknown["rule"])
        self.assertEqual(scheduled["ml"], unknown["ml"])
        self.assertEqual("matched", scheduled["rule"]["status"])
        self.assertEqual(8, len(scheduled["rule"]["evidence_event_ids"]))
        self.assertEqual("expected_authorized_activity", scheduled["context"]["status"])
        self.assertEqual("needs_review", unknown["context"]["status"])

    def test_partial_or_ambiguous_schedule_cannot_clear_review(self):
        partial = dict(approval(), port_high=33106)
        result = self.build([partial])["context"]
        self.assertEqual("needs_review", result["status"])
        self.assertEqual("context_mismatch", result["context_status"])
        with self.assertRaisesRegex(ValueError, "multiple network approval"):
            self.build([approval(), approval()])


if __name__ == "__main__":
    unittest.main()

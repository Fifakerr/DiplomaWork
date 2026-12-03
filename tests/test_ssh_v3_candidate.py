"""Check v3 SSH review triage while retaining underlying detector outputs."""

import unittest

from ssh_v3_candidate import build_v3_ssh_finding


def sources(failures):
    rows, lines = [], {}
    for line in range(1, failures + 2):
        action = "Accepted" if line == failures + 1 else "Failed"
        kind = "login_success" if action == "Accepted" else "password_failure"
        ref = f"SRC#L{line}"
        rows.append({"event_id": ref, "raw_ref": ref, "event_time": f"2026-12-03T13:07:0{line}Z",
                     "event_type": kind, "host": "lab-v3", "user": "labuser"})
        lines[ref] = (f"Dec  3 08:07:0{line} lab-v3 sshd[100]: {action} password "
                      f"for labuser from 127.0.0.1 port {41000 + line} ssh2")
    return rows, lines


def ml_result():
    return {"result_id": "OBS-X:ml", "observation_id": "OBS-X", "case_type": "authentication",
            "window_start_utc": "2026-12-03T13:07:00Z",
            "window_end_utc": "2026-12-03T13:08:00Z",
            "detector_id": "frozen-ssh-ml", "detector_version": "sha256:example",
            "status": "no_match", "score_type": "candidate_score", "score": 0.2,
            "evidence_event_ids": []}


def record():
    return {"schema_version": 1, "context_id": "CTX-1", "source_ref": "lab-schedule:CTX-1",
            "approved_by": "project-lab-operator", "recorded_at_utc": "2026-12-03T12:00:00Z",
            "valid_from_utc": "2026-12-03T13:07:00Z", "valid_until_utc": "2026-12-03T13:08:30Z",
            "activity_scope": "controlled_password_retry_exercise", "host": "lab-v3", "user": "labuser",
            "origin_ip": "127.0.0.1", "max_password_failures": 2}


class V3SshCandidateTests(unittest.TestCase):
    def build(self, failures, records=()):
        events, raw_lines = sources(failures)
        return build_v3_ssh_finding("OBS-X", events, raw_lines, ml_result(),
                                    window_start_utc="2026-12-03T13:07:00Z",
                                    window_end_utc="2026-12-03T13:08:00Z",
                                    context_records=records)

    def test_one_error_is_no_finding(self):
        result = self.build(1)
        self.assertEqual("no_match", result["rule"]["status"])
        self.assertEqual("no_finding", result["context"]["status"])

    def test_two_errors_keep_evidence_and_prior_context(self):
        result = self.build(2, [record()])
        self.assertEqual("matched", result["rule"]["status"])
        self.assertEqual(["SRC#L1", "SRC#L2", "SRC#L3"], result["rule"]["evidence_event_ids"])
        self.assertEqual("finding", result["hybrid"]["status"])
        self.assertEqual("expected_authorized_activity", result["context"]["status"])
        self.assertEqual("finding", result["context"]["underlying_finding_status"])
        self.assertEqual("no_match", result["ml"]["status"])

    def test_no_or_wrong_context_keeps_review(self):
        self.assertEqual("needs_review", self.build(2)["context"]["status"])
        wrong = dict(record(), user="someone_else")
        result = self.build(2, [wrong])
        self.assertEqual("context_mismatch", result["context"]["context_status"])
        self.assertEqual("needs_review", result["context"]["status"])


if __name__ == "__main__":
    unittest.main()

# SSH v3 context-policy candidate

`ssh_context_policy.py` is a standalone, **synthetic-only** engineering
candidate. It annotates an existing SSH rule/ML/OR result; it does not change
any frozen v1/v2 detector, model, finding, or held-out comparison. No opened
H01/H02/S2 case is used to fit, select, or evaluate this policy. The candidate
has no live approval lookup or verified issuer identity.

## Input boundary

`apply_ssh_context(observation_id, events, raw_lines, rule_result,
ml_result, hybrid_result, records=())` receives:

- One bounded list of `ssh_parser.py` password-failure and login-success
  events. Event IDs must equal their `raw_ref`; result evidence must resolve
  to those IDs. Rule, ML, and OR results follow the existing contracts.
- A dictionary from each event's `raw_ref` to its **verified original sshd
  line**. The caller must verify the source file and SHA-256 before supplying
  it. The policy parses the origin IP from the exact `Failed password` or
  `Accepted password` source line, because the frozen normalized SSH event
  does not contain origin IP. An absent or changed source line is an error.
- Zero or more independently supplied context records. They are separate
  from events and labels; no `case_id`, construction label, reviewer label,
  or detector score is accepted as a record field.

An example *synthetic* record has the exact schema:

```json
{
  "schema_version": 1,
  "context_id": "LAB-SSH-01",
  "source_ref": "lab-schedule:LAB-SSH-01",
  "approved_by": "lab-operator",
  "recorded_at_utc": "2026-12-02T09:50:00Z",
  "valid_from_utc": "2026-12-02T09:59:00Z",
  "valid_until_utc": "2026-12-02T10:05:00Z",
  "activity_scope": "controlled_password_retry_exercise",
  "host": "lab-host",
  "user": "alice",
  "origin_ip": "127.0.0.1",
  "max_password_failures": 3
}
```

The record must be created no later than its validity start. Its UTC
interval is half-open and at most 15 minutes. The `activity_scope` value is
deliberately restricted to a controlled password-retry exercise; a generic
account-access approval cannot make a burst expected. The count bound is an
integer from zero to ten. Every parsed event must match the record's host,
user, IP, and time; the episode must contain one success, no more failures
than the bound, and all failures must precede success. A same-second tie is
resolved only by source-line order. An invalid-user attempt cannot match.

The source-line timestamp lacks year and UTC offset. The policy therefore
uses the caller's already-normalized UTC event time and requires the caller
to provide a verified, bounded source. A string inside a JSON record cannot
prove its own creation time or issuer identity: the laboratory must commit
the schedule before capture, and a real SOC integration would need an
authenticated change-management source.

## Output and fail-closed behavior

The output keeps `rule_result_id`, `ml_result_id`, `hybrid_finding_id`,
`underlying_finding_status`, `underlying_priority`, and the original OR
evidence IDs. It adds `policy_version`, `context_status`, `context_ref`,
triage `status`, and `priority`. The rule, ML, and OR objects are never
modified. A context match is **not proof** that a login was authorised, and
`needs_review` is not an attack verdict.

| Existing OR result | Record check | Candidate triage result |
|---|---|---|
| `finding`, both detectors available | Exactly one full match | `expected_authorized_activity`, informational; original finding and priority retained in separate fields |
| `finding`, one detector unavailable | Even with a matching record | `needs_review`, retaining the original finding and priority |
| `finding` | None, mismatch, or multiple matches | `needs_review`, retaining the original priority |
| `no_finding` | Any valid record state | `no_finding` |
| `incomplete` | Any valid record state | `incomplete`, unknown priority |

Malformed, overlong, retrospective, or label-bearing records raise an error
rather than producing a match. A wrong host, user, origin, time, failure
bound, invalid user, or reversed same-second order leaves a matched detector
finding in review. Synthetic tests cover these outcomes and direct use of
`ssh_parser.py` output. The old 30 opened held-out cases remain untouched.

## Next data gate

Before a real laboratory replay, commit exact new development-group plans,
the narrow schedule, capture-code hashes, and split membership. Collect and
audit source files only afterward. Score development cases, then use separate
later validation groups to decide whether this candidate should be kept.
The full criteria and network-behavior target are in
[the v3 development plan](V3_ERROR_ANALYSIS_AND_DEVELOPMENT_PLAN_2026-12-01.md).

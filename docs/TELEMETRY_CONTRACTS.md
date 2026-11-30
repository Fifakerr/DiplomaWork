# Version 1 telemetry and detector contracts

These contracts define the first offline SSH vertical slice and the adapters
needed for later Wazuh and network ingestion. The Python implementation must
not treat a rule alert as the only source of ML events.

## Event envelope

| Field | Type and meaning |
|---|---|
| `schema_version` | Integer `1` |
| `event_id` | Unique source-derived ID, currently `source#L<number>` |
| `case_type` | `authentication` or `network` |
| `source_id` | Provenance identifier, not a scenario label |
| `event_time_utc` | Time observed by the source, ISO 8601 with UTC offset |
| `ingest_time_utc` | Collection time or `null` if unavailable in offline evidence |
| `host`, `user` | Entity fields or `null`; never infer missing identity |
| `event_type` | Source-normalised type, for example `password_failure` |
| `raw_ref` | Source line or frame reference resolving to retained evidence |

For a `network` TCP connection event, the envelope also has a `network`
object with `orig_ip`, `orig_port`, `resp_ip`, `resp_port`, `proto`,
`conn_state`, and `zeek_uid`. The current adapter retains a Zeek row's
line-derived event ID as its stable evidence reference; a Zeek UID is useful
metadata but may change on replay. Invalid or non-TCP rows are reported as
skipped references rather than silently converted to valid connections.

The current `ssh_parser.py` output is a source adapter: it already supplies
`event_id`, `event_time`, `host`, `user`, `event_type`, and `raw_ref`.
The first prototype maps `event_time` to `event_time_utc` and sets
`ingest_time_utc=null` because journal ingestion time was not recorded.
The year and UTC offset are explicit per source; crossing a year or offset
boundary requires separate timestamp metadata, not an inferred conversion.

Zeek `conn.log` is separate network telemetry. Its connection UID and
`conn.log#L<number>` identify a row, while IPs, ports and timestamps link it
to a journal event where the evidence supports a unique match. Missing or
ambiguous joins remain explicit. A Zeek row alone has no SSH authentication
outcome or attack label.

## Detector result

Each result has `observation_id`, `case_type`, a UTC window, `detector_id`,
`detector_version`, `status`, `score_type`, optional numeric `score`, and
`evidence_event_ids`. Allowed statuses are `matched`, `no_match`, and
`unavailable`. `no_match` means the detector ran and found no match;
`unavailable` means it did not produce a usable result. A rule result uses
`score_type=boolean`; an ML candidate uses `score_type=candidate_score`.
The ML score is not an attack probability without separate calibration.
Labels and second-review decisions are never detector inputs.
The first network rule and logistic-candidate results use this same shape with
`case_type=network`. Their offline comparison retains separate detector
records; there is no network fusion policy yet.

## Network feature record

The offline network feature extractor uses the same bounded Zeek observations
as the rule but loads them without invoking the rule. Its output has one
record per episode with source provenance, UTC bounds, and resolvable event
IDs outside a numeric `features` object. The `features` object has six fields
defined in `NETWORK_FEATURES_V1_2026-11-29.md`; it contains no labels,
scenario identifiers, absolute endpoint or port values, rule status, or
rule score. The first network ML candidate consumes only these six numeric
fields; feature records retain provenance and source references separately.

## Hybrid review result

The first comparator is a versioned `Rules OR ML` policy on the same complete
SSH episode. It retains both detector results, disagreement, reason codes,
unioned resolvable evidence references, and a review priority. A rule match
always remains reviewable. An unavailable ML result does not cancel a rule
match and is not recorded as an ML negative. Priority is not a probability.
The first prototype is offline and does not block accounts or send alerts to
a production SOC.

The final evaluation uses complete episodes as units. Development groups may
fit transformations and models; validation may select candidates only under
the documented protocol; held-out groups are opened once after freezing.
The two paired 24 November validation episodes retain their disclosed
pre-commit replay deviation and are not quantitative validation evidence.

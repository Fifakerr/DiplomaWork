# Independent review of four laboratory groups

Please review only the four accompanying case packets. They contain
pseudonymised SSH journal lines or Zeek connection rows plus the operator's
action record. All activity was confined to an authorised local Kali lab;
no external systems were targeted. The telemetry establishes what happened,
while the operator record supplies the authorisation context. A suspicious
sequence can therefore be an authorised exercise.

For **each of the 20 case IDs**, return:

| case_id | label | short_basis | reviewer_id | reviewed_at_utc |
|---|---|---|---|---|
| H01-A | | | | |
| H01-B | | | | |
| H01-C | | | | |
| H01-D | | | | |
| H01-E | | | | |
| H02-A | | | | |
| H02-B | | | | |
| H02-C | | | | |
| H02-D | | | | |
| H02-E | | | | |
| NH01-A | | | | |
| NH01-B | | | | |
| NH01-C | | | | |
| NH01-D | | | | |
| NH01-E | | | | |
| NH02-A | | | | |
| NH02-B | | | | |
| NH02-C | | | | |
| NH02-D | | | | |
| NH02-E | | | | |

Use exactly one label per case: `benign` for an ordinary authorised action,
`benign_unusual` for an authorised action that resembles a suspicious
pattern, `simulated_attack` for a controlled simulation of an unauthorised
action, or `uncertain` when the record and source disagree or the intent is
unclear. Give a short factual basis tied to the operator record and source
lines. Use one reviewer ID consistently and provide a UTC completion time;
the same time can apply to all cases reviewed together.

The packet contains no construction labels, feature vectors, rule findings,
ML scores, or expected detector outcomes. Please do not seek those materials
before returning the review. The four source packets are:

- `SSH_HOLDOUT_RUN01_REVIEW_PACKET_2026-11-30.md`
- `SSH_HOLDOUT_RUN02_REVIEW_PACKET_2026-11-30.md`
- `NETWORK_HOLDOUT_RUN01_REVIEW_PACKET_2026-11-30.md`
- `NETWORK_HOLDOUT_RUN02_REVIEW_PACKET_2026-11-30.md`

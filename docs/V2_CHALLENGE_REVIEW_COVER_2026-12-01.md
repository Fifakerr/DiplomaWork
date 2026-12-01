# Review request: ten new laboratory cases

Review only the two accompanying source packets and this cover. They contain
pseudonymised SSH journal lines or Zeek connection rows, operator action
records, and the pre-capture laboratory inventory schedule. The schedule
was written by the project team before capture; it is not an external
organisation's change approval. All activity was confined to the
authorised Kali loopback lab. No construction labels, detector results,
feature values, or expected answers are included.

For each case, return a row with `case_id`, one `label`, a short basis **in
your own words** citing the operator record and relevant source line numbers,
one consistent `reviewer_id`, and `reviewed_at_utc`. Please do not use an
example answer from the project team. If the intent or source is unclear,
use `uncertain` and explain why.

Allowed labels:

- `benign`: ordinary authorised action.
- `benign_unusual`: authorised action that resembles a suspicious pattern.
- `simulated_attack`: a controlled simulation of an unscheduled or
  unauthorised action, not a real intrusion.
- `uncertain`: source and record disagree or intent cannot be established.

| case_id | label | short_basis with source lines | reviewer_id | reviewed_at_utc |
|---|---|---|---|---|
| S2-A | | | | |
| S2-B | | | | |
| S2-C | | | | |
| S2-D | | | | |
| S2-E | | | | |
| N2-A | | | | |
| N2-B | | | | |
| N2-C | | | | |
| N2-D | | | | |
| N2-E | | | | |

Source packet names after source audit:

- `SSH_HOLDOUT_RUN01_REVIEW_PACKET_2026-12-01.md`
- `NETWORK_HOLDOUT_RUN01_REVIEW_PACKET_2026-12-01.md`

The project can record the returned review and compare it with the
separately sealed construction labels. It cannot independently verify
reviewer identity or packet isolation without additional evidence from the
reviewer.

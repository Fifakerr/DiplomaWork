# First network rule development replay

The first network case is a **development-only** connection-pattern sample,
separate from SSH authentication. The initial action plan was committed in
`9991968` before capture. Run01 was incomplete and remains diagnostic as
recorded in `NETWORK_DEV_CAPTURE_ABORTED_2026-11-27_RUN01.md`. The repeat
plan and capture-mechanics fix were committed in `15f30b8` before run02.
The complete run02 Zeek source, label-free episode bounds, and separate
construction labels were committed in `b91dc7c` before the network rule's
first replay.

## Source and provenance

`network-dev-20261127-run02` ran only on the Kali clone's loopback
`127.0.0.1`. Its raw PCAP and action receipt are retained outside Git in
`lab_inbox/network-dev-20261127-run02/` on V: and the clone's
`/mnt/diploma-data/network-dev-20261127-run02/`. The 22,051-byte PCAP has
SHA-256 `d971f49e5e18e31894528bce6b7b7cacf91603d87779a8706a4fd095f75d11c4`.
`tcpdump` reported 265 captured packets and zero kernel drops. The offline
Zeek replay used `-C -r` with JSON logging and yielded 57 `conn.log` rows,
committed as `tests/fixtures/network_dev_zeek_conn_2026-11-27.jsonl`,
SHA-256 `6e88a31b2d7a6c6c1741902c5021a94c46a7dacde793fecbe51c1deb88cd5418`.
All rows have the same loopback origin and responder. The first 25 have
`conn_state=SF`; the remaining 32 have `conn_state=REJ`.

`network_zeek.py` maps each row to a UTC connection event and stable
`NETSRC-...#L<number>` evidence reference. The parser and replay account for
skipped and unassigned rows. In this sample, all 57 rows belong to exactly
one of the three complete action intervals; none was skipped or unassigned.
The episode manifest contains only bounds and provenance. Construction labels
are in `tests/fixtures/network_dev_scenario_labels_2026-11-27.json` and are
not read by the parser or rule.

## Frozen preliminary rule and observed result

The predeclared rule checks each origin/responder pair for at least **eight
distinct destination ports within 30 seconds**. A finding points to the
first source rows that cross the threshold. `replay_network.py` produces
label-free `demo/network_dev_rule.json`:

| Episode | Zeek connections | Distinct destination ports | Rule result | Construction label |
|---|---:|---:|---|---|
| `ND01-A` | 25 | 1 | `no_match` | `benign` |
| `ND01-B` | 16 | 16 | `matched` | `benign_unusual` |
| `ND01-C` | 16 | 16 | `matched` | `simulated_attack` |

The authorised inventory and simulated sweep deliberately have similar
connection patterns. A network-only rule cannot determine the operator's
authorisation from Zeek rows. ND01-B is a false-alarm *scenario* under its
construction label; this is not a measured false-positive rate. These three
scripted intervals on one loopback VM have no independent second review,
validation group, or held-out test. No network ML model, hybrid network
decision, Wazuh adapter, or operational metric is claimed.

The inspected [published 14 February flow CSV](CSE_CIC_IDS2018_FULL_FLOW_AUDIT_2026-11-27.md)
was not used here because it lacks connection identities and an unambiguous
clock for these windows. The next data step is more varied controlled network
groups, including benign multiport activity and different scan rates, with
independent scenario reviews and frozen split assignments before scoring.

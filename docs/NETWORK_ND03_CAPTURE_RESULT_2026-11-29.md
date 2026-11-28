# ND03 validation capture and source freeze

The [ND03 plan](NETWORK_ND03_VALIDATION_PLAN_2026-11-29.md) and capture
script were committed as `7b3c28d` before traffic generation. ND03 is
preassigned to `validation`, separate from the ND01/ND02 development groups.
It is an internal challenge set selected with knowledge of the rule, not a
held-out or representative operational sample. This record was prepared
before any ND03 rule or feature replay.

The six actions ran only on the Kali clone's `127.0.0.1` loopback interface.
The raw PCAP and complete action receipt are retained outside Git on V: at
`V:/DIPLOMA/lab_inbox/network-val-20261128-nd03-run01/` and in the guest's
`/mnt/diploma-data/network-val-20261128-nd03-run01/`. The 24,291-byte PCAP
has SHA-256
`e4cd8d7265066171f041875116ac369c4ae998114a613effa357c2d47b46059c`.
`tcpdump` reported 293 captured packets and zero kernel drops. Offline Zeek
9.0.1 replay with `-C -r` and JSON logging yielded 71 `conn.log` rows,
SHA-256
`e7faf7d00a8a4a6c0c68890d04aca39947f37d8c96443e5774d546f20a2eb7fc`.
The exact source is committed as
`tests/fixtures/network_nd03_zeek_conn_2026-11-28.jsonl`.

| Case | Recorded action UTC | Zeek rows | Port count | States |
|---|---|---:|---:|---|
| `ND03-A` | 20:04:25–20:04:26 | 25 | 2 | 25 `SF` |
| `ND03-B` | 20:05:01–20:05:02 | 8 | 8 | 8 `REJ` |
| `ND03-C` | 20:05:37–20:06:07 | 11 | 11 | 11 `REJ` |
| `ND03-D` | 20:06:42–20:07:12 | 11 | 11 | 11 `REJ` |
| `ND03-E` | 20:07:47–20:08:33 | 9 | 9 | 9 `REJ` |
| `ND03-F` | 20:09:08–20:09:08 | 7 | 7 | 7 `REJ` |

All 71 rows have TCP and loopback endpoints, zero `missed_bytes`, unique
Zeek UIDs, and exactly one planned action interval. ND03-A reached two
temporary services 13 and 12 times; each other row reached one of the
planned closed ports. No row was skipped or unassigned in the source audit.
The label-free episode manifest is
`tests/fixtures/network_nd03_episodes_2026-11-28.json`; construction labels
are stored separately in
`tests/fixtures/network_nd03_scenario_labels_2026-11-28.json`.

The [reviewer-only packet](NETWORK_ND03_REVIEW_PACKET_2026-11-29.md) contains
operator records and every Zeek connection with its source-line number,
sorted by event time. It excludes construction labels and detector outputs.
Independent scenario review is pending. The user should forward only that
packet, without this capture report, the plan, label file, or later rule and
feature results. Rule and feature code remain frozen from before this group.

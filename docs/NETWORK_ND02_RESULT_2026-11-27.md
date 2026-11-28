# ND02 varied network development group

ND02 extends the first network engineering sample with fast and slow
multiport activity. The [capture plan](NETWORK_ND02_CAPTURE_PLAN_2026-11-27.md)
and capture script were committed as `d65f416` before traffic generation.
The complete Zeek source, label-free episode bounds, separate construction
labels, and [reviewer packet](NETWORK_ND02_REVIEW_PACKET_2026-11-27.md) were
committed as `d1bb03d` before the frozen ND01 rule was replayed on ND02.
The rule's eight-port, 30-second threshold was not changed for this group.
After replay, the packet's row display was sorted by event time for readability;
the frozen Zeek source, case bounds, operator records, and label-free content
were unchanged. Original Zeek line references remain visible.

## Capture checks

All traffic was limited to `127.0.0.1` inside the Kali clone. The single
PCAP and full action receipt are retained outside Git under
`V:/DIPLOMA/lab_inbox/network-dev-20261127-nd02-run01/` and in the guest's
`/mnt/diploma-data/network-dev-20261127-nd02-run01/`. The 34,300-byte PCAP
has SHA-256
`35d11d027340ea4ad8989ce3ec683d15d51fae34b913bc308bf66262cc36e992`.
`tcpdump` reported 412 captured packets and zero kernel drops. An offline
Zeek 9.0.1 replay with `-C -r` and JSON logging produced 84 connection rows,
SHA-256
`3cde157de05577ab9ac9180cc22fc3afaf28f57adc4405d134a9cd9a62b73d83`.
The exact rows are committed as
`tests/fixtures/network_nd02_zeek_conn_2026-11-27.jsonl`.

The receipt records 84 connection attempts across five bounded actions.
All 84 Zeek rows have TCP and loopback endpoints, zero `missed_bytes`, and
belong to exactly one action interval. ND02-A contains 40 completed `SF`
connections to one port. ND02-B through ND02-E contain respectively 10, 12,
10, and 12 `REJ` rows on the planned closed-port ranges. The parser skipped
zero rows; the replay left zero rows unassigned. Source references of the
form `NETSRC-...#L<number>` resolve to lines in the committed JSONL source.

## Frozen rule replay

`replay_network.py` used only the label-free episode manifest and Zeek rows.
Its output is `demo/network_nd02_rule.json`. The separate construction-label
file was not read by the detector.

| Case | Connections | Distinct destination ports | Construction label | Rule result |
|---|---:|---:|---|---|
| `ND02-A` | 40 | 1 | `benign` | `no_match` |
| `ND02-B` | 10 | 10 over about 41 seconds | `benign_unusual` | `no_match` |
| `ND02-C` | 12 | 12 in under 1 second | `benign_unusual` | `matched` |
| `ND02-D` | 10 | 10 over about 41 seconds | `simulated_attack` | `no_match` |
| `ND02-E` | 12 | 12 in under 1 second | `simulated_attack` | `matched` |

These outcomes match the predeclared expectations. They show the temporal
boundary and the rule's inability to distinguish a permitted fast inventory
from a simulated fast sweep. The slow simulated sweep does not trigger.
These are five scripted scenarios on one VM, not a validation set or a
measured detection rate. No network ML or hybrid network decision has been
evaluated on this group.

## Independent scenario review

On 29 November 2026, the user forwarded a colleague's five labels and written
bases. The user confirmed that the colleague saw only the ND02 reviewer
packet, without the assistant's example labels, construction labels, or rule
outputs, and that `reviewer` and `2026-11-28T19:47:30Z` apply to all five
cases. The responses are transcribed verbatim in
`tests/fixtures/network_nd02_second_review_2026-11-28.json`. The colleague's
identity and packet access were not independently verified by the project.

All five second-review labels agree with the predeclared construction labels.
The review checks the scenario interpretation against the operator records
and Zeek evidence; it does not establish operational ground truth or a
detection rate. Against these labels, ND02-C is an alert on an authorised
inventory and ND02-D is a non-alert on a simulated slow sweep. The reviewer
did not see this result document or the detector output while assigning
labels, according to the user's confirmation.

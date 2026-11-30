# Network held-out capture receipts (source stage only)

The two network plans and capture script were committed before collection in
`d67ff02`. The paired runner was committed in `2bbe015`. Kali produced only
loopback TCP traffic on 30 November 2026 UTC. The user ran the paired command
in Kali and copied both capture directories to the ignored host
`V:/DIPLOMA/lab_inbox/` folder. No detector or ML replay was run on these
groups at this stage.

| Group | Cases | Planned connections | PCAP bytes | PCAP SHA-256 | tcpdump packets / drops |
|---|---:|---:|---:|---|---:|
| `network-holdout-20261130-run01` | 5 | 48 | 16,938 | `6b16fc14c1aede656b44d21bea024ec07471ec3f72ea6368badb3097498b4745` | 204 / 0 |
| `network-holdout-20261130-run02` | 5 | 56 | 20,352 | `9852875d91d00e00a2e294f72cf652c50d38a99fb1890746497115380e523ccc` | 245 / 0 |

The host recomputed both PCAP hashes and matched the receipts. It also
matched each receipt's plan and capture-script hash to the committed files,
checked five ordered actions per group, the declared attempt counts and
construction labels, and at least 35 seconds between all adjacent actions,
including the cross-group gap. The first group ran 13:28:16–13:30:40 UTC;
the second ran 13:31:17–13:35:35 UTC.

PCAP receipt checks do not yet prove 48 and 56 attributable Zeek connections.
Offline Zeek extraction, row-level source audit, reviewer packets, independent
review and the one-time held-out detector comparison remain pending. These
PCAPs are retained as raw evidence, not a measured detection result.

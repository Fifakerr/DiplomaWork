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

The frozen Zeek 9.0.1 binary previously extracted under the Kali clone's
home directory was used for offline `-C -r` replay with JSON logging. The
source-only replay script was updated and committed as `9afd399` before use.
It sets the same `ZEEKPATH` and `ZEEK_PLUGIN_PATH` directories documented in
`ZEEK_SSH_SAMPLE_2026-11-27.md`. The raw Zeek outputs are retained beside the
PCAPs in `lab_inbox`; the approved JSONL sources and reviewer packets were
committed as `5c3eb54` before any held-out detector replay.

| Group | Zeek TCP rows | Zeek source SHA-256 | Skipped / unassigned rows |
|---|---:|---|---:|
| `network-holdout-20261130-run01` | 48 | `a430df7b526094151320d351c781f908edac223d604448323136c78f658c4eec` | 0 / 0 |
| `network-holdout-20261130-run02` | 56 | `fecbe5e7c2a0dfaf43b6620cceb6ceafc95f5ac8c67c3b9667a3c1a3ddb59a48` | 0 / 0 |

Every row has TCP, loopback endpoints, zero `missed_bytes`, a unique Zeek UID,
the planned destination port and `SF` or `REJ` state, and exactly one declared
action interval. The complete per-case row counts are 18/6/9/6/9 and
22/10/7/7/10. The frozen source loader accepted both committed manifests
without skipped or unassigned rows. These are source-quality checks, not a
detection result.

The clone's first resume from an old saved state froze, and a 2 GB cold boot
also did not complete. A fresh 4 GB cold boot completed; the existing Zeek
9.0.1 package was used without a new installation. The crash and boot attempts
occurred after both PCAPs and receipts were already copied to V: and did not
alter those hashes. Independent review and the one-time held-out comparison
remain pending.

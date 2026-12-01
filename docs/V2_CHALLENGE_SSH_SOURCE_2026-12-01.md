# SSH v2 challenge: capture and source-stage audit

The `ssh-holdout-20261201-run01` plan was committed as `b83c976` before
capture. The fixed evaluator and its 29 file hashes were committed as
`0087c0c` before capture. The group was collected on 1 December 2026 in
the `kali-expanded-60gb` guest, using only `127.0.0.1` for planned SSH
attempts. Raw journals and the receipt remain in ignored
`V:/DIPLOMA/lab_inbox/ssh-holdout-20261201-run01/`.

| Case | Action interval UTC | Failed / accepted passwords | Raw journal lines | Status |
|---|---|---:|---:|---|
| S2-A | 12:59:56–12:59:56 | 0 / 1 | 3 | complete |
| S2-B | 13:04:57–13:05:01 | 1 / 1 | 6 | complete |
| S2-C | 13:10:02–13:10:15 | 3 / 1 | 14 | complete |
| S2-D | 13:15:16–13:15:29 | 3 / 1 | 13 | complete |
| S2-E | 13:20:30–13:20:41 | 2 / 1 | 10 | complete |

Each gap between consecutive action intervals was exactly 301 seconds.
The raw receipt SHA-256 is
`c873afe63a5deb6bd8526cdf6934682b516060958276b5cd10ef0b1a62f999e8`.
Its recorded plan SHA-256 is
`95addb0980cf9e8760c800b05f49d273d7261f4dfe214b09675ae56106d9d1b9`;
its capture-script SHA-256 is
`c4c52a3fac7267966a307be31fdcb3dff5cbe448a5bdfb67e2422f2348eb96aa`.
The host recomputed receipt and source hashes, confirmed reversible
pseudonymisation, and found no `Failed password` or `Accepted password`
line from a non-loopback address in any episode journal. The five committed
pseudonymised sources and their hashes are listed in
`tests/fixtures/ssh_holdout_2026-12-01_run01_episodes.json`.

**Capture deviation:** while the script was waiting between S2-A and S2-B,
the host made service SSH connections through VirtualBox NAT to restore
command access. One successful connection completed at about 13:01 UTC;
an earlier batch-mode attempt was rejected. These were outside every
declared action interval and absent from all five bounded source journals.
They do violate the runbook's request for no unrelated SSH activity during
the wider capture period. This limitation is retained rather than hidden;
the group should be treated as a selected laboratory challenge, not a
pristine continuous SSH timeline.

`docs/SSH_HOLDOUT_RUN01_REVIEW_PACKET_2026-12-01.md` contains only operator
records and pseudonymised source lines. Its case labels are stored
separately. No held-out rule, feature, ML, or context replay was performed
at this source stage. The network source audit is recorded in
`docs/V2_CHALLENGE_NETWORK_SOURCE_2026-12-01.md`; reviewer response and
one-time comparison remain pending.

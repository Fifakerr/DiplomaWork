# v3 development source capture — 3 December 2026

**Status:** source collection, integrity checks, and user-confirmed
independent review response are recorded. Fixed v3 candidates have been
applied to development data; untouched validation remains. These captures
are small, controlled localhost exercises, not an estimate of SOC detection
accuracy.

## Complete development groups

| Modality | Group | Cases | Committed source and review packet |
| --- | --- | ---: | --- |
| SSH | `ssh-20261203-run04` | 5 | [episode manifest](../tests/fixtures/ssh-20261203-run04-episodes.json), [review packet](ssh-20261203-run04-review-packet.md) |
| SSH | `ssh-20261203-run05` | 5 | [episode manifest](../tests/fixtures/ssh-20261203-run05-episodes.json), [review packet](ssh-20261203-run05-review-packet.md) |
| Network | `network-dev-20261203-run01` | 5 | [episode manifest](../tests/fixtures/network-dev-20261203-run01-episodes.json), [review packet](network-dev-20261203-run01-review-packet.md) |
| Network | `network-dev-20261203-run03` | 5 | [episode manifest](../tests/fixtures/network-dev-20261203-run03-episodes.json), [review packet](network-dev-20261203-run03-review-packet.md) |

The original [registration](V3_DEVELOPMENT_PRECAPTURE_2026-12-03.md),
[SSH replacement registration](V3_SSH_RECOVERY_PRECAPTURE_2026-12-03.md),
and [network replacement registration](V3_NETWORK_RECOVERY_PRECAPTURE_2026-12-03.md)
preceded the corresponding actions and bind their plans and capture scripts
by SHA-256. The original `ssh-20261203-run01/run02` and
`network-dev-20261203-run02` are incomplete; their partial source and the
reason for exclusion are in the [interruption record](V3_DEVELOPMENT_ABORT_2026-12-03.md).
No UTC action slot was moved after it had been missed. The replacement groups
have new IDs, plans, schedules, and frozen hashes.

For each complete group, `audit_v3_development_capture.py` checked all five
action slots, completion status, copied plan and source hashes, and event
gaps. The SSH logs were converted to pseudonymised, line-addressable fixtures.
The network PCAPs were processed with Zeek 9.0.1 into JSON `conn.log` rows.
The raw journals and PCAPs remain in ignored `lab_inbox` on V:, outside Git;
the committed manifests give the source hashes. Construction intent labels
are in separate fixture files and are absent from the reviewer packets.

The two network sources have these additional capture checks:

| Group | PCAP SHA-256 | Zeek rows and SHA-256 | Kernel drops |
| --- | --- | --- | ---: |
| `network-dev-20261203-run01` | `45f9bf461043dbf03b6a89e3ed71d4c66d96b0a1451e47a099f5faa0023b7e3b` | 56; `06d2c21e84adffea7982f8bcebbbef3ab38be625e4ce76e08612113aa652104a` | 0 |
| `network-dev-20261203-run03` | `646a4ad214d9420d7996d32cc580d39ea964a7d1b517a6bcaba577ae68107d2f` | 64; `c381630cfe57a2acd7a93626dda4b524535fa99424bf508af6dc6e77ef8d2297` | 0 |

For `run03`, the receipt records 272 captured packets, all five cases as
`complete`, and actions starting at 16:30:00, 16:32:00, 16:34:00,
16:36:00, and 16:38:00 UTC within their registered windows. The cleaned
64-row Zeek source assigns 30, 9, 9, 8, and 8 rows respectively, with no
unassigned rows. The source-only preparation generated a label-free manifest,
separate construction labels, and a reviewer packet without running a detector.

Kali was shut down normally after capture. The Windows sleep settings,
temporarily extended to keep the host awake during timed capture, were
restored to their original 20 minutes for AC and battery.

## Next evidence gates

1. The user forwarded the reviewer response and confirmed it is the
   independent result; see the [review record](V3_DEVELOPMENT_REVIEW_2026-12-07.md).
   The sole difference from the construction intent labels is V3ND3-A,
   preserved as a review disagreement.
2. The fixed candidate application is documented in the
   [v3 development result](V3_DEVELOPMENT_CANDIDATE_RESULT_2026-12-08.md).
   It is an in-sample development diagnostic only.
3. Candidate code, model, source, feature, and threshold hashes are frozen in
   [the 8 December manifest](../plans/v3_candidate_freeze_2026-12-08.json).
   Prospectively register two new validation groups per modality, then run
   each candidate once on those untouched groups.

The existing November held-out and December v2 challenge cases are opened
examples; they cannot be reused to select or fit a v3 candidate. The current
20 development cases are not a held-out v3 result.

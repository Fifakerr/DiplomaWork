# SSH held-out capture and source freeze

The two SSH plans were committed in `d67ff02` before collection. The paired
runner was committed in `2bbe015`, and its receipt-hash field in `ea12eb3`,
also before collection. The user ran the paired capture in Kali on
30 November 2026, copied both complete capture directories to the ignored
host `V:/DIPLOMA/lab_inbox/` folder, and sent the completion output.

| Group | Action interval UTC | Failed passwords | Accepted passwords | Minimum between-episode gap | Raw receipt SHA-256 |
|---|---|---:|---:|---:|---|
| `ssh-holdout-20261130-run01` | 13:37:00–13:57:35 | 9 | 5 | 301 s | `a49df50a954b84df87f57f6f829eefe3e103e7a6a9ea339d2862036110c18c37` |
| `ssh-holdout-20261130-run02` | 14:02:36–14:23:30 | 14 | 5 | 301 s | `f88c47c2bc07cb5c5823e147ac939f032972e835bc724830dc001e3866d10a23` |

All ten receipt entries have status `complete`; the 301-second minimum also
holds across the group boundary. The host recomputed raw and sanitised log
hashes, confirmed that reverse substitution exactly recovers each raw
journal, and checked the planned count of password failures and exactly one
accepted password per episode. The raw logs and passwords remain outside Git.
The ten pseudonymised journals, label-free source manifests, separate
construction labels, and reviewer-only packets were committed as `ac3d1b0`
before any held-out rule or ML replay.

The reviewer packets are
`docs/SSH_HOLDOUT_RUN01_REVIEW_PACKET_2026-11-30.md` and
`docs/SSH_HOLDOUT_RUN02_REVIEW_PACKET_2026-11-30.md`. They contain the
operator records and source lines, but omit construction labels and detector
results. Independent review is pending. Capture completion is a source
quality finding, not a detection result or an accuracy estimate.

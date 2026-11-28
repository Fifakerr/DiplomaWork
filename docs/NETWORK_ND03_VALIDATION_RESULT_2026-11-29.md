# ND03 frozen network rule and feature replay

The ND03 action plan was committed as `7b3c28d` before capture. The complete
Zeek source, label-free episode bounds, separate construction labels, and
reviewer-only packet were committed as `014662a` before any ND03 rule or
feature output was inspected. Capture checks and source hashes are in
`NETWORK_ND03_CAPTURE_RESULT_2026-11-29.md`. The rule remains eight distinct
destination ports per origin/responder pair within 30 seconds; neither its
code nor the six-feature extractor was adjusted for ND03.

The rule replay read only the committed Zeek source and label-free manifest.
Its output is `demo/network_nd03_rule.json`. The separate feature replay
produced `demo/network_nd03_features.json` with the same feature-set version
as the ND01/ND02 development output. The default feature command still loads
only those development groups; ND03 required an explicit `--manifest`.
Neither output contains construction labels or reviewer decisions.

| Case | Zeek rows | Distinct ports | Construction label | Frozen rule |
|---|---:|---:|---|---|
| `ND03-A` | 25 | 2 | `benign` | `no_match` |
| `ND03-B` | 8 | 8 | `benign_unusual` | `matched` |
| `ND03-C` | 11 | 11 | `benign_unusual` | `matched` |
| `ND03-D` | 11 | 11 | `simulated_attack` | `matched` |
| `ND03-E` | 9 | 9 | `simulated_attack` | `no_match` |
| `ND03-F` | 7 | 7 | `simulated_attack` | `no_match` |

Both replays reported zero skipped and zero unassigned source rows. Rule
evidence references resolve to Zeek source lines in the relevant episode.
The feature vectors retain provenance outside their numeric `features` map.
ND03-C and ND03-D have nearly identical connection count, port diversity,
`REJ` fraction, event span, and median interarrival despite opposite
authorisation contexts. Their network metadata does not establish intent.

The table compares outcomes with **predeclared construction labels** only.
Independent second-review labels are pending. Under those construction
labels, ND03-B and ND03-C are alerts on permitted inventories, while ND03-E
and ND03-F are non-alerts on simulated sweeps. ND03 is a six-episode,
deliberately selected challenge group on the same VM as development. It is
not a held-out test and cannot yield an operational accuracy estimate.
Do not fit a model, tune a threshold, or revise features using ND03.

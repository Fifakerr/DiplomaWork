# v3 network recovery capture registration — 3 December 2026

`network-dev-20261203-run02` missed its final slot after four complete cases.
Its partial PCAP is preserved outside Git and excluded from development
training and evaluation. The original plan and schedule remain unchanged.

The replacement group `network-dev-20261203-run03` is assigned to
`development` before capture. It retains the predeclared five behavior and
intent scenarios of `run02`, with new case IDs `V3ND3-A` through `E` and
new, nonoverlapping localhost ports 34080–34407. Its one-minute UTC action
slots start at 16:30, 16:32, 16:34, 16:36, and 16:38. The exact connections,
pauses, labels, and source notes are in the [plan](../plans/network-dev-20261203-run03.json).

The separate [laboratory schedule](../plans/v3_network_recovery_lab_schedule_2026-12-03.json)
covers only the two authorised inventory sweeps. This is project-authored
context, not independent organisational approval. The
[freeze](../plans/v3_network_recovery_precapture_freeze_2026-12-03.json)
binds the unchanged capture runner and helper, plan, and schedule by SHA-256.
No detector or reviewer result was used to choose the replacement. A missed
slot again excludes the whole group from five-case development evaluation.
Before `run03` has produced any source rows, the fixed network behavior fit
contract names `run01` and `run03` as its only eligible ten-case training pair;
the partial `run02` remains ineligible.

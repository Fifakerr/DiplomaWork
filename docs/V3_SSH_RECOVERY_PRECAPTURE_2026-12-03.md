# v3 SSH recovery capture registration — 3 December 2026

The registered SSH groups `ssh-20261203-run01` and `run02` were interrupted
before completion. Their partial journals remain in `lab_inbox/v3_aborted_20261203`
and are excluded from development evaluation. Their original plans and slots
remain frozen.

The replacement development groups are `ssh-20261203-run04` and `run05`, with
five cases each. The existing deterministic split policy assigns `run03` to
`held_out_test`; that ID is reserved and has not been captured. The policy
assigns `run04` and `run05` to `development`. These IDs and actions were chosen
before the new capture and without viewing detector or reviewer results.

The new UTC windows are 15:10–15:39:30 for `run04` and 15:45–16:14:30 for
`run05`, with 90-second action slots starting seven minutes apart. The exact
case order, password-error counts, operator intent, and pseudonyms are in the
two plan JSON files. The separate slot files bind every case to its window.
The project laboratory context schedule records four authorised retry
exercises before capture; it is project-authored context, not proof of external
organisational approval.

The [recovery freeze](../plans/v3_ssh_recovery_precapture_freeze_2026-12-03.json)
records SHA-256 hashes of the runner, frozen helper and split policy, both
plans and slot files, and the laboratory schedule. The capture must run the
registered runner in Kali without detector or model execution. Each case must
produce the declared number of failed password connections, one successful
password connection, a stable raw journal, and a sanitised copy with hashes.
Any missed slot or incomplete receipt remains an interruption, not a valid
five-case group.

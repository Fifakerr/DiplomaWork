# Pre-registered SSH capture groups: run02 and run03

| Field | Planned value |
|---|---|
| Prepared at (UTC) | 2026-11-22T12:52:36Z |
| Lab | User-authorised local Kali VirtualBox VM `kali` |
| Source | Complete `journalctl -u ssh --no-pager -o short` intervals |
| Raw destination | Ignored `lab_inbox/`; only sanitised copies may enter Git |
| Rule baseline commit | `d865d8d7c377078a32025f3e7776321c54831cf0` |
| Rule SHA-256 | `01220F8D04535D6A8E5F6AC990584D7BA60055672B7D0E99B3E58E445CF97EDC` |
| Parser SHA-256 | `E81DF59836EBE555CFFD0A15C3DB5207CB555366B04DDC642B7D832AFCBF98CB` |
| Evaluation SHA-256 | `93A71FE5B9B9910CE09A7E0D5A95B4123F8DA1C474D7DD2DED8AEA5A107BC705` |

Groups will be captured in numeric order. The split is determined by
`split_policy.py`, independently of detector results:

| Group ID | Split | Episode ID | Planned action | Initial label |
|---|---|---|---|---|
| `ssh-20261122-run02` | `development` | `lab_ssh_run02_benign_one_2026-11-22` | Authorised user enters one wrong password, then the correct password | `benign` |
| `ssh-20261122-run02` | `development` | `lab_ssh_run02_attack_three_2026-11-22` | Operator simulates credential guessing with three wrong passwords, then the correct password | `simulated_attack` |
| `ssh-20261122-run03` | `validation` | `lab_ssh_run03_benign_three_2026-11-22` | Authorised user deliberately enters three wrong passwords, then the correct password | `benign_unusual` |
| `ssh-20261122-run03` | `validation` | `lab_ssh_run03_attack_two_2026-11-22` | Operator simulates credential guessing with two wrong passwords, then the correct password | `simulated_attack` |

All connections will target the VM's own SSH service through a localhost-only
VirtualBox forward. The operator will record the guest hostname and numeric
UTC offset, start and end clock readings, commands, and whether each intended
login succeeds. Within and between groups, begin the next action more than
five minutes after the previous successful login; this keeps the rule's
five-minute windows separate. Export each complete episode interval from the
journal without excluding auxiliary lines. Preserve order and line numbers in
sanitised copies, and verify that reverse substitution reproduces the raw
source exactly.

The simulated attacks use a lab account and do not represent unauthorised
real-world access. Scenario labels are defined by these action records, not
by the rule output. Request a second review with the labels and detector
results hidden. Do not use development observations as validation evidence.
Do not tune the rule on `run03` and then describe the same group as an
untouched test. No held-out test is included in this plan.

This document records the groups, actions, labels, split, and baseline before
either capture. No SSH events or findings from these groups have been
observed at registration time.

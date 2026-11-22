# Pre-registered SSH capture group: run04

| Field | Planned value |
|---|---|
| Prepared at (UTC) | 2026-11-22T14:05:25Z |
| Lab | User-authorised local Kali VirtualBox VM `kali` |
| Group and split | `ssh-20261122-run04`, `development` from `split_policy.py` |
| Source | Complete `journalctl -u ssh --no-pager -o short` episode intervals |
| Raw destination | Kali `~/ssh-capture-raw/`, outside Git |
| Rule baseline commit | `e0933ea` |
| Rule SHA-256 | `01220F8D04535D6A8E5F6AC990584D7BA60055672B7D0E99B3E58E445CF97EDC` |
| Parser SHA-256 | `E81DF59836EBE555CFFD0A15C3DB5207CB555366B04DDC642B7D832AFCBF98CB` |
| Evaluation SHA-256 | `93A71FE5B9B9910CE09A7E0D5A95B4123F8DA1C474D7DD2DED8AEA5A107BC705` |

The machine-readable action plan is `plans/ssh-20261122-run04.json`. It
declares two complete actions, in order:

| Episode ID | Operator action | Initial scenario label |
|---|---|---|
| `lab_ssh_run04_benign_two_2026-11-22` | Authorised user deliberately enters two wrong passwords, then the correct password | `benign_unusual` |
| `lab_ssh_run04_attack_three_2026-11-22` | Operator simulates credential guessing with three wrong passwords, then the correct password | `simulated_attack` |

The VM's own SSH service at `127.0.0.1` is the only target. The runner will
wait at least 301 seconds between actions. Record the guest hostname, UTC
offset, full journal intervals, file hashes, command exit codes, and event
counts. Preserve the raw source outside Git and register only sanitised logs
after verifying exact reverse substitution. Assign labels from the actions,
not the detector result; hide labels and detector outputs from the second
reviewer.

This is a development-group collection and a first live run of the new
capture automation. Repeating a scenario on the same VM does not create an
independent operational accuracy estimate. No events from this group had
been captured when this plan was written.

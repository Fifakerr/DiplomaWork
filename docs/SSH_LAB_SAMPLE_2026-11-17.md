# First Kali SSH laboratory sample

This is a format and evidence-trace check, not a real-world detection accuracy
estimate. The sample came from the user-authorised local VirtualBox VM named
`kali`, after the powered-off baseline snapshot
`ssh-lab-baseline-2026-11-17` was taken.

| Field | Value |
|---|---|
| Source | `journalctl -u ssh --since '2026-11-17 13:07:00' --no-pager -o short` |
| Source year and UTC offset | `2026`, `-05:00` (guest `date +%z` returned `-0500`) |
| Guest hostname | `10` (guest `hostname` output) |
| Captured local interval | 2026-11-17 13:07:08 to 13:07:39 |
| Captured UTC interval | 2026-11-17 18:07:08Z to 18:07:39Z |
| Raw local file, excluded from Git | `lab_inbox/ssh-lab-2026-11-17.raw.log` |
| Raw SHA-256 | `0F821FD71A63D92F6CC73FB8552A60CA5BDF823CE60C518637CDC3273EE62169` |
| Sanitised fixture | `tests/fixtures/lab_ssh_2026-11-17.log` |
| Sanitised SHA-256 | `960708A43E62F5245ECFB7A6BDAA7C48946F46B6BA0702C854958470E5B5321A` |

Sanitisation changed the log host token `10` to `lab-host-01` and the account
name `kali` to `labuser` consistently. The loopback address `127.0.0.1`,
timestamps, order, process names, PIDs, ports, and line count were preserved.
The raw file remains in the ignored local inbox; only the sanitised fixture is
versioned.

The operator deliberately entered three incorrect SSH passwords, then made a
successful password login to the same account on the same VM. The episode's
`simulated_attack` label is stored separately in
`tests/fixtures/scenario_labels.json` and was recorded from those controlled
actions, not from the rule output. A second independent reviewer has not yet
checked the label.

The current parser recognises the three `sshd-session` `Failed password` lines
and one `Accepted password` line. It reports the other six PAM,
`unix_chkpwd`, and connection-status lines as skipped rather than counting
them as additional password failures. The finding cites lines 2, 4, 6, and 9
of the sanitised fixture. This one controlled episode cannot support a
precision or recall claim.

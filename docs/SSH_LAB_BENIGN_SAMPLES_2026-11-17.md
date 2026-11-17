# Kali SSH benign laboratory samples

These are controlled format and false-alert checks on the user-authorised
VirtualBox VM `kali`, using the existing
`ssh-lab-baseline-2026-11-17` snapshot. They are not representative
real-world false-positive-rate measurements. The guest's numeric UTC offset
was `-0500`; `journalctl -u ssh -o short` supplied the source lines.

## One password error, then success

The operator deliberately entered one incorrect password, followed by a
successful password login to the same account on the same VM. This action
record gives the separate `benign` scenario label in
`tests/fixtures/scenario_labels.json`; a second reviewer has not yet checked
it.

| Field | Value |
|---|---|
| Local capture interval | 2026-11-17 13:27:07 to 13:27:57 |
| Raw file, excluded from Git | `lab_inbox/ssh-benign-one-2026-11-17.raw.log` |
| Raw SHA-256 | `DAD751E954353EF1DCAE5E49AE343C89566CA8098A5EB6F31979B3BA28BF3908` |
| Sanitised fixture | `tests/fixtures/lab_ssh_one_failure_2026-11-17.log` |
| Sanitised SHA-256 | `DBA0A8E1AF8168B53DE391F1693763343926DAEB38BCD5B714845767DB16E0FC` |
| Observed SSH events | 1 `Failed password`, 1 `Accepted password` |
| Replay | 5 lines: 2 events, 3 skipped auxiliary lines, 0 findings |

The log host token `10` was replaced with `lab-host-01`, and the account
`kali` with `labuser`. Loopback address, timestamps, order, process names,
PIDs, ports, and line count were preserved. Line-by-line comparison against
the ignored raw file confirmed only these consistent substitutions.

## Two password errors, then success

The operator deliberately entered two incorrect passwords in separate SSH
connections, then made a successful password login. This action record gives
the separate `benign_unusual` label; a second reviewer has not yet checked it.

| Field | Value |
|---|---|
| Local capture interval | 2026-11-17 13:37:37 to 13:38:28 |
| Raw file, excluded from Git | `lab_inbox/ssh-benign-two-2026-11-17.raw.log` |
| Raw SHA-256 | `DAADDA296673592E39136B4E8A3E8E546D274B97192ECD6C41E22A8D14746C4C` |
| Sanitised fixture | `tests/fixtures/lab_ssh_two_failures_2026-11-17.log` |
| Sanitised SHA-256 | `DACAEB6B8D5BD1E6F0D3D675456831B88BB1C4810EA094529433C5743AFBF597` |
| Observed SSH events | 2 `Failed password`, 1 `Accepted password` |
| Replay | 8 lines: 3 events, 5 skipped auxiliary lines, 0 findings |

The same host and account substitutions were applied to every line, with
other fields preserved. Line-by-line comparison against the ignored raw file
confirmed only those substitutions. The first successful login was at
13:27:39 and the second episode's first failure was at 13:37:56, a gap of
10 minutes 17 seconds. The combined event stream therefore stays below the
three-failure threshold in each five-minute window.

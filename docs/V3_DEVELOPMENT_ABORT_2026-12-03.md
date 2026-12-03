# v3 development capture interruption — 3 December 2026

**First interruption:** the registered SSH development groups are incomplete
and must not be used as ten-case training or validation groups. Network capture
had not begun at the time of that interruption. The [pre-capture registration](V3_DEVELOPMENT_PRECAPTURE_2026-12-03.md)
and its freeze remain unchanged; no missed UTC slot was moved after the fact.

The Kali VM started with 4096 MB RAM and SSH and NAT connectivity were
verified. Both SSH capture processes loaded the committed plans, passed
their dry-run checks in Kali, and waited for their absolute UTC slots.
At 13:00 UTC `V3SD1-A` completed: zero password failures and one accepted
password login. Its receipt reported a stable journal, three raw lines,
and status `complete`. At 13:07 UTC the next action did not start within
its slot. VirtualBox recorded `Guest seems to be unresponsive` after about
57 minutes of VM runtime. The guest screen stayed black and a new SSH
connection failed; the two original sessions later accepted interrupts.
Their tracebacks showed both runners still sleeping before their next
scheduled action. Both were stopped, preventing further planned attempts.

The two partial raw group directories were copied to ignored host storage:
`V:\DIPLOMA\lab_inbox\v3_aborted_20261203`. The first group's copied
receipt contains only `V3SD1-A`; the second contains no episodes. The
copied first-case raw journal SHA-256 is
`caee4d52900ebc15f5299f9246cde91faf481e14cbab93b20493ea60043e4204`;
the sanitised journal SHA-256 is
`f861364cfc912a0c33d028cd47f2f220015608b2afd64002caf8d468643f0a2e`.
Both hashes, the plan hash, and the slot-file hash were verified against
the copied receipt. The raw journal remains outside Git. The preserved
VirtualBox log is `lab_inbox/v3_aborted_20261203/VBox-20261203-1302.log`,
SHA-256 `2a7941340fa456ab2d595a3e2b31a891cc39a70533364f28c33a1bb953451db2`.
The log also records a graphics-client stop error during shutdown; it does
not prove that error caused the earlier stall.

After the partial evidence was copied, `sudo systemctl poweroff` and an
ACPI power-button signal did not complete. With the user's explicit
approval, VirtualBox `poweroff` stopped the VM. `showvminfo` then reported
`poweroff`; memory allocation was reduced from 4096 to 3072 MB while off.
The host had about 0.9 GB free RAM during the stall. That suggests memory
pressure is worth testing, but no root cause has been established.

Before another group, boot Kali with the new RAM setting, confirm the
filesystem and SSH/network readiness, and test that a short timed wait
actually advances. Register **new** group IDs, future UTC slots, schedules,
and capture-code hashes in Git before repeating SSH actions. Do not use
`ssh-20261203-run01` or `run02` as complete v3 development evidence.
At that point, the pre-registered network groups had not produced PCAPs. Any
missed 14:25–14:45 UTC slot would require a fresh future plan.

## Later network capture and second interruption

Kali was restarted headless with 2560 MB RAM. The two network groups used
the unchanged pre-capture plans and runner. `network-dev-20261203-run01`
completed all five registered cases. Its raw PCAP is 24,456 bytes with
SHA-256 `45f9bf461043dbf03b6a89e3ed71d4c66d96b0a1451e47a099f5faa0023b7e3b`;
`tcpdump` reported zero kernel drops. Independent receipt audit verified the
five slots, copied plan and PCAP hashes. Zeek 9.0.1 produced 56 JSON rows,
SHA-256 `06d2c21e84adffea7982f8bcebbbef3ab38be625e4ce76e08612113aa652104a`.
This group is retained as complete development evidence.

`network-dev-20261203-run02` completed `V3ND2-A` through `D`, then its runner
reported `network slot missed: V3ND2-E` after the 14:44 UTC action window.
The four-case receipt and 21,296-byte PCAP were preserved in ignored storage
at `lab_inbox/v3_aborted_20261203/network-dev-20261203-run02`. The copied PCAP
matches receipt SHA-256
`fd999b78f0c6d2982c819a6a14d36f869fef34933dd34bdf5b8e5d710eb73718`;
`tcpdump` reported zero kernel drops. This partial group is excluded from
five-case development training and evaluation.

VirtualBox logged a guest heartbeat loss of about 283 seconds, then recovery,
near the missed slot. The host command tool also timed out in this interval.
Windows System log `Microsoft-Windows-Kernel-Power` event 506 records entry to
Modern Standby at 14:43:10 UTC, reason `Idle Timeout`; event 507 records exit
at 14:48:05 UTC, reason `Input Keyboard`. Thus host sleep explains this second
missed slot. No matching sleep events were found around the earlier SSH VM
stall, whose cause remains unknown. A copy of
the VirtualBox log is in `lab_inbox/v3_aborted_20261203/VBox-20261203-1448.log`,
SHA-256 `e72e91165b9f5f2671547059dd98993e4f800fd7b904bf8acb53949c203a7365`.
The original `run02` slot must not be moved after the fact. A replacement
network group needs a new ID, prospective plan, schedule and freeze.

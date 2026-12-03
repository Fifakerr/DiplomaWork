# v3 development capture interruption — 3 December 2026

**Outcome:** the registered SSH development groups are incomplete and must
not be used as ten-case training or validation groups. Network capture had
not begun. The [pre-capture registration](V3_DEVELOPMENT_PRECAPTURE_2026-12-03.md)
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
The pre-registered network groups also require fresh future plans if their
14:25–14:45 UTC slots are missed; they have not produced PCAPs.

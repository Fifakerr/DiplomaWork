# Pre-registered SSH capture group: ssh-20261122-run01

| Field | Planned value |
|---|---|
| Prepared at (UTC) | 2026-11-22T12:01:01Z |
| Capture group ID | `ssh-20261122-run01` |
| Predeclared split | `development` (`split_policy.py`) |
| Lab | User-authorised local Kali VirtualBox VM `kali` |
| Rule baseline commit | `8fa71f3cbd2292fd8cb757c9f0e3d49279cabcaf` |
| Rule file SHA-256 before capture | `01220F8D04535D6A8E5F6AC990584D7BA60055672B7D0E99B3E58E445CF97EDC` |
| Source to collect | Complete `journalctl -u ssh -o short` intervals, including auxiliary lines |
| Raw destination | Ignored `lab_inbox/` directory; sanitised copies only may enter Git |

Two actions are planned in this one capture group, in this order:

1. A legitimate lab user deliberately enters three incorrect SSH passwords,
   then the correct password for the same account and host. Record the local
   start and end clock readings around the whole action.
2. In a controlled credential-guessing simulation, the operator enters two
   incorrect SSH passwords, then the correct password for the same account
   and host. Start this action **more than five minutes after** the first
   action's successful login so the rule's windows cannot overlap. Record
   separate local start and end clock readings.

The operator will record the guest's numeric UTC offset, hostname, exact
commands, action times, and whether each login succeeded. Export each complete
interval as a separate raw journal file. Preserve source order and line
numbers in sanitised copies. Keep initial scenario labels outside detector
input and request a second review without showing detector results.

This file records intent and split before capture. No SSH events, labels,
findings, or test measurements from this group exist at registration time.
The `development` split means these observations can check the parser and
rule but cannot serve as validation or held-out accuracy evidence.

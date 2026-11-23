# Pre-registered paired SSH and network capture: ssh-20261123-run01

| Field | Planned value |
|---|---|
| Prepared at UTC | 2026-11-23T16:24:28Z |
| Lab | User-authorised local Kali VirtualBox VM `kali` |
| Group and split | `ssh-20261123-run01`, `development` from `split_policy.py` |
| SSH source | Full `journalctl -u ssh --no-pager -o short` interval per action |
| Network source | `tcpdump` on guest `lo`, capture filter `tcp port 22`, one PCAP covering both actions |
| Offline network reader | Available `tshark` 4.6.6; Zeek is absent and will not be installed for this capture |
| Raw destination | Guest home outside repository, then ignored host `lab_inbox/` |
| Rule baseline commit | `29bb699` |
| Rule SHA-256 | `01220F8D04535D6A8E5F6AC990584D7BA60055672B7D0E99B3E58E445CF97EDC` |
| Parser SHA-256 | `E81DF59836EBE555CFFD0A15C3DB5207CB555366B04DDC642B7D832AFCBF98CB` |
| Capture runner SHA-256 | `24A36173556AD30D7F3AE4878270609FADF35A0A5841F471985DBE8DF208B387` |

The machine-readable action plan is `plans/ssh-20261123-run01.json`. Capture
the actions in order:

| Episode ID | Action | Initial scenario label |
|---|---|---|
| `lab_ssh_paired_benign_one_2026-11-23` | Authorised user enters one incorrect password in one SSH connection, then the correct password in another | `benign` |
| `lab_ssh_paired_attack_three_2026-11-23` | Operator simulates guessing with three incorrect passwords in separate SSH connections, then the correct password | `simulated_attack` |

Start the loopback PCAP before the first action and stop it after the second
action. The existing runner enforces at least 301 seconds between actions and
captures complete SSH journal intervals. Record guest hostname and UTC offset,
capture start/end, hashes, and source line/frame counts. Keep raw PCAP and
raw journal outside Git. The host's temporary control connection uses the VM's
NAT interface and is excluded by the `lo` capture interface.

For each parsed SSH password outcome, use the source IP and ephemeral source
port in its `sshd` line, destination `127.0.0.1:22`, TCP protocol, and time to
find its PCAP connection. Extract frame number, epoch time, IPs, TCP ports,
TCP stream, and SYN/FIN/RST flags with `tshark`. Require a unique matching TCP
stream whose observed interval contains the SSH event time with a declared
small allowance for syslog second precision. Record ambiguous or missing
matches without inventing a link. Network traffic cannot establish whether
the password was accepted; that outcome comes from the SSH journal.

Labels are defined by these controlled actions before detector replay.
This group is a development integration check on one loopback VM, not an
independent operational accuracy estimate. Seek a separate blinded second
review after the sanitised sources and action bounds are registered.

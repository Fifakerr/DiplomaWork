# Pre-registered paired SSH and network capture: ssh-20261124-run01

Prepared at `2026-11-24T10:26:02Z`, before capture. The machine-readable
action plan is `plans/ssh-20261124-run01.json`. The deterministic split is
`validation`; it will not be reassigned based on the detector result.

The two episodes are, in order: `lab_ssh_paired_benign_one_2026-11-24`
(authorised user, one incorrect password then success; `benign`) and
`lab_ssh_paired_attack_three_2026-11-24` (operator-simulated guessing,
three incorrect passwords then success; `simulated_attack`). Each password
attempt uses a separate localhost SSH connection. The runner waits at least
301 seconds between episodes and rejects an action over 240 seconds or one
that crosses the guest local date or UTC offset.

Capture the entire action pair with `tcpdump -i lo -U -s 0 -nn -w ...
'tcp port 22'` in the Kali VM. The independent authentication source is
`journalctl -u ssh --no-pager -o short` for each action. Keep raw journals,
PCAP and credentials outside Git. The host control connection uses the VM
NAT interface and is excluded by loopback capture. Use installed `tshark`
offline to match each password outcome to a unique TCP stream by source IP,
source port, destination `127.0.0.1:22`, and timestamp, allowing 1 second
before and 2 seconds after the observed connection interval for the journal's
whole-second precision. Retain both log line and PCAP frame references.
Packets alone do not reveal password acceptance or authorisation.

Baseline at plan time: commit `6bcc5e8`; `ssh_rule.py` SHA-256
`01220F8D04535D6A8E5F6AC990584D7BA60055672B7D0E99B3E58E445CF97EDC`;
`ssh_parser.py` SHA-256
`E81DF59836EBE555CFFD0A15C3DB5207CB555366B04DDC642B7D832AFCBF98CB`;
`capture_ssh_lab.py` SHA-256
`319025ABAC1FDF5DE39B004F230A6F4F7401562A63AE4320BA5E1F544386554A`;
`join_ssh_pcap.py` SHA-256
`A028DAFBA2F4B38D6DC5DDF4CFD6DF2E088CE469FB0A1E41481EA4A1F7F48FE4`.

Register action bounds, source hashes, initial labels, and the split before
first detector replay. This controlled, repeated loopback capture is an
integration check. It is not an independent estimate of operational accuracy.

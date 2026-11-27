# Paired SSH journal and loopback PCAP: 24 November 2026

The user-authorised Kali VM supplied a controlled, repeated localhost SSH
capture. The pre-capture action plan and baseline hashes were committed in
`c03b49d`. `ssh-20261124-run01` was assigned `validation` by the fixed hash
policy. The local VM clock was UTC-05:00 and the guest hostname was `10`.
The raw receipt, journals and PCAP remain outside Git in ignored
`lab_inbox/ssh-20261124-run01/` and in the guest's home directory. The
sanitised journals preserve every line and replace host `10` with
`lab-host-01` and account `kali` with `labuser`; reverse substitution and
receipt hashes were checked. The network PCAP remains raw and is not sent
to the scenario reviewer.

| Field | N01-A | N01-B |
|---|---|---|
| Initial action label | `benign` | `simulated_attack` |
| Action UTC | 10:29:25–10:29:28 | 10:34:30–10:34:45 |
| Journal interval UTC | 10:29:24–10:29:33 | 10:34:29–10:34:50 |
| Failed / accepted passwords | 1 / 1 | 3 / 1 |
| Journal lines; parsed outcomes | 6; 2 | 12; 4 |
| Raw journal SHA-256 | `bfc862be8d9883aec7b2f72b01f75b5e1a97c947c248e6132e5eb7ce8c6c61de` | `627ecd1c154d3618f4141c371f4969961f507f5a21a6ff3f27857b5086dc909d` |
| Sanitised journal SHA-256 | `aafb8dee1d4928c37663600e55101e709878bd53950e1ec0904818dbf071a521` | `1a747b53f2501a0eaf5d97c3d3d2ade1a624dfc6da7231d214fb28314ff00c9a` |
| Runner status | `complete` (3 seconds) | `complete` (15 seconds) |
| Rule finding | 0 | 1, journal lines 2, 5, 8, 10 |

The plan SHA-256 was
`c64b7bfc24cca1e728b536f50f6fbe58c4330baf88c38d5bf7372c35b4cb2871`.
The two actions were separated by 302 seconds from the first action end to
the second action start. A separate `tcpdump` on `lo` captured 190 packets
with zero kernel drops, including all six SSH connections. The 56,408-byte
PCAP SHA-256 is
`0b4795330dedf3f22986145f05bacac3fe477f946e90fa639bee3a346c9b2dcd`.

`join_ssh_pcap.py` used installed TShark offline to pair each SSH outcome
with one TCP stream based on its source IP and port, destination
`127.0.0.1:22`, and observed time. The allowance is one second before and
two seconds after the TCP interval because the journal reports whole
seconds. All six links are unique; the machine-readable results are
`tests/fixtures/ssh_network_join_*_2026-11-24.json`.

| Case | Journal source lines | PCAP SYN frames | TCP streams |
|---|---|---|---|
| N01-A | 2, 4 | 1, 28 | 0, 1 |
| N01-B | 2, 5, 8, 10 | 69, 96, 123, 151 | 2, 3, 4, 5 |

The SSH journal, not the encrypted packet payload, supplies the password
outcome. The operator record, not either telemetry source, supplies the
scenario's authorisation or simulation intent. This demonstrates a
cross-source join on one loopback VM; it does not establish external network
generalisation, an ML result, or operational detection accuracy. The
second-review packet is
`docs/SSH_REVIEW_PACKET_NETWORK_RUN01.md`.

On 27 November 2026, the user forwarded the colleague's two labels and
written bases, and confirmed that the colleague had seen only the N01 packet,
without the assistant's example labels or rule results. The user reported
`reviewer` and `2026-11-27T10:14:21Z` for both cases. The colleague's identity
and packet access were not independently verified by the project. Both
responses are transcribed verbatim in the evaluation register and agree with
the initial scenario labels. This confirms the stated scenario interpretation,
not operational ground truth or detector accuracy.

## Protocol deviation

The sanitised sources, labels and split were prepared before the new rule
results were inspected and were committed in `6e26b2a`. However, the first
full test suite was invoked immediately before that commit. Its evaluation
test called `evaluate_episodes` against the new working-tree sources and
failed on a hard-coded list length. It did not print the new findings, but
the detector had technically executed before the registration commit. The
result was subsequently viewed after commit; the unchanged rule produced
zero findings for N01-A and one for N01-B. This group retains its
predeclared `validation` split, but its ordering deviation and small,
repeated lab sample bar it from any quantitative validation claim. No rule or
threshold was changed using these observations.

After copying and verifying the source data, the temporary guest public-key
authorisation and script directory were removed. The SSH service was
stopped, the temporary `eth0` connection taken down, and the VM powered off
normally. VirtualBox reported `poweroff`; its temporary NAT port forward
and the host's temporary private/public key files were then removed.

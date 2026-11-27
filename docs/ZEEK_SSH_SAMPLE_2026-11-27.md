# Zeek SSH connection sample from the paired Kali capture

On 27 November 2026, the user-authorised Kali VM replayed the 24 November
loopback PCAP (`lab_inbox/ssh-20261124-run01/lo-ssh.pcap`, SHA-256
`0b4795330dedf3f22986145f05bacac3fe477f946e90fa639bee3a346c9b2dcd`)
with Zeek 9.0.1. The Kali repository's Zeek 5.1.1 package was unusable on
the current glibc. Instead, the official Ubuntu 24.04 Zeek 9.0.1 core
package from the [Zeek binary repository](https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/amd64/)
was downloaded, verified against its published SHA-256
`46a73b7f1a899b57123846cc7ef6939007b3d65a7cf612ace59aec2181d7de15`,
and extracted under the guest home directory. No Kali system package or
service was installed for this replay.

The offline command was run from a clean output directory with the extracted
`share/zeek` and `share/zeek/builtin-plugins` directories in `ZEEKPATH`, the
extracted `lib/zeek/plugins` in `ZEEK_PLUGIN_PATH`, and:

```sh
zeek -C -r /home/kali/network-capture-raw/ssh-20261124-run01/lo-ssh.pcap LogAscii::use_json=T
```

The first replay without `-C` reported invalid TCP checksums from the
loopback capture and produced incomplete `OTH` rows. `-C` ignores those
checksums for this offline lab replay. It yielded six JSON `conn.log` rows,
each with `service=ssh`, `conn_state=SF`, and `missed_bytes=0`. The raw Zeek
output is kept outside Git in
`lab_inbox/ssh-20261124-run01/zeek-conn-20261127.raw.jsonl`.
The same six lab-only rows are in
`tests/fixtures/zeek_ssh_conn_2026-11-24.jsonl`, SHA-256
`6522bc92424fc2ebca1b0c49ad31bb3aa94dbb1e29fb4d609d7b15e83a36610f`.
Zeek UIDs can vary on a repeat replay, so compare connection fields and
source ports rather than requiring byte-identical regenerated files.

`join_ssh_zeek.py` linked all six parsed SSH password outcomes to unique
Zeek rows by origin IP/port, responder `127.0.0.1:22`, and a declared time
allowance of one second before and two seconds after the connection interval.
Its committed results are
`tests/fixtures/ssh_zeek_join_benign_2026-11-24.json` and
`tests/fixtures/ssh_zeek_join_attack_2026-11-24.json`. The links agree with
the prior PCAP SYN timestamps within one millisecond. Zeek writes rows by
connection completion rather than necessarily by start time; the final two
connections appear in reverse start order, and the join does not rely on
line order.

Zeek connection metadata confirms transport-level activity and byte counts.
It does not reveal the SSH password outcome or whether the action was
authorised. This is one loopback sample from one VM, not a network anomaly
benchmark or a trained network model.

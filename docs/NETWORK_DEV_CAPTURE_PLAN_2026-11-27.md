# First network engineering capture plan

Prepared before capture or network detector replay on 27 November 2026.
This is a **development-only engineering sample**, not validation or a held-out
test. It will not be entered into the SSH authentication episode register.
The case is network connection behaviour visible in Zeek `conn.log`, not an
SSH password outcome. All generated traffic is limited to the clone Kali
VM's `127.0.0.1` loopback interface.

Capture group: `network-dev-20261127-run01`. Use one continuous `tcpdump`
PCAP on `lo`, with action intervals and UTC timestamps in a separate receipt.
Keep the raw PCAP outside Git on the clone's `/mnt/diploma-data` and in the
host's ignored `lab_inbox`. Process it offline with Zeek. No external host is
contacted, and no Wazuh or permanent service is started.

| Case | Planned action | Construction label |
|---|---|---|
| `ND01-A` | 25 TCP connections to one temporary listening service on `127.0.0.1:28080` | `benign` |
| `ND01-B` | 16 connection attempts to closed loopback ports 28100–28115 as an authorised inventory action | `benign_unusual` |
| `ND01-C` | 16 connection attempts to closed loopback ports 28200–28215 as a simulated unauthorised sweep | `simulated_attack` |

Separate the actions by at least 35 seconds so their 30-second windows do not
overlap. The intended preliminary rule is eight or more distinct destination
ports reached by one origin toward one responder within 30 seconds. It should
ignore the benign high-volume single-port case and match both sweeps. This
does not make a rule alert proof of unauthorised activity: ND01-B and ND01-C
have similar connection patterns by construction. A future model must not use
the exact port range or case ID as a label proxy.

Acceptance checks for capture: the receipt gives bounded action times and
expected attempt counts; the PCAP hash and packet count are recorded; Zeek
produces connection rows with resolvable source references; the source and
destination remain loopback; and a replay detects the intended distinct-port
counts without reading the construction labels. Keep skipped or unrelated
rows explicit. No accuracy metric is derived from this group.

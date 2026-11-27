# ND02 controlled network capture plan

Prepared before capture and before any ND02 detector replay. This is a
**development-only** engineering group on the Kali clone's loopback address
`127.0.0.1`. It is not a validation or held-out group. No external host,
persistent service, Wazuh, or network ML model is involved. The frozen ND01
rule remains eight distinct destination ports for one origin/responder pair
within 30 seconds; ND02 must not be used to retune it.

Capture one continuous `tcpdump` PCAP on `lo`. Keep the PCAP and full action
receipt outside Git in `V:/DIPLOMA/lab_inbox` and the clone's
`/mnt/diploma-data`. Replay the PCAP offline with the already installed Zeek.
Leave at least 35 seconds between the end of one action and the start of the
next. The script records UTC bounds for each action and drains capture for
three seconds after the last connection.

| Case | Operator action | Construction label | Planned rule result |
|---|---|---|---|
| `ND02-A` | 40 successful connections with one-byte payload to one temporary service on port 28380 | `benign` | `no_match` |
| `ND02-B` | Authorised inventory of 10 closed ports 28400–28409, 4.5 seconds between attempts | `benign_unusual` | `no_match` |
| `ND02-C` | Authorised inventory of 12 closed ports 28500–28511, 0.06 seconds between attempts | `benign_unusual` | `matched` |
| `ND02-D` | Controlled simulated unauthorised sweep of 10 closed ports 28600–28609, 4.5 seconds between attempts | `simulated_attack` | `no_match` |
| `ND02-E` | Controlled simulated unauthorised sweep of 12 closed ports 28700–28711, 0.06 seconds between attempts | `simulated_attack` | `matched` |

The scenario labels reflect the operator's predeclared intent. They are not
inputs to Zeek, the parser, or the rule. A separate reviewer should receive
only the raw connection extract and operator notes, without construction
labels or detector outputs. Rule results above are expectations, not measured
outcomes. A fast authorised inventory is intentionally difficult for a
network-only detector to distinguish from a fast simulated sweep; a slow
simulated sweep tests the 30-second boundary.

Accept the capture only if the receipt confirms all 84 actions (40, 10, 12,
10, 12), the PCAP has a recorded SHA-256 and zero kernel drops, and Zeek
recovers exactly 84 attributable TCP connection rows with the planned port
sets, valid timestamps, and loopback origin/responder. Account explicitly for
skipped or unassigned rows. Keep any incomplete run as diagnostic and make a
new run ID for a retry. Do not derive accuracy or false-positive rates from
these five scripted episodes.

# ND03 controlled network validation plan

Prepared on 29 November 2026 in the user's local time before capture, Zeek
replay, feature extraction, or rule scoring. The current UTC date at planning
was 28 November, so the planned capture ID starts `20261128`. ND03 is a
**preassigned internal validation group**, never a training group or held-out
test. It is a deliberately selected laboratory challenge set on one Kali VM;
its size and construction cannot yield operational accuracy estimates.

The frozen network rule is eight distinct destination ports for one
origin/responder pair in 30 seconds. The frozen episode feature code is commit
`ff9076e`. Neither rule nor features will be changed using ND03 outcomes.
All traffic stays on the clone's `127.0.0.1` loopback interface. Use one
continuous `tcpdump` PCAP on `lo`, separate UTC action bounds, at least 35
seconds between actions, and a three-second final capture drain. Store the
raw PCAP and full action receipt outside Git on the guest data partition and
host V: drive. Replay the PCAP offline with Zeek 9.0.1; do not install or
start Wazuh, a database, Docker, or persistent services.

| Case | Predeclared operator action | Construction label | Expected frozen-rule result |
|---|---|---|---|
| `ND03-A` | 25 successful one-byte TCP connections alternating between two temporary local services on ports 29280 and 29281 | `benign` | `no_match` |
| `ND03-B` | Authorised fast inventory of exactly eight closed local ports 29300–29307, 0.10 seconds between attempts | `benign_unusual` | `matched` |
| `ND03-C` | Authorised medium-paced inventory of 11 closed local ports 29400–29410, 2.7 seconds between attempts | `benign_unusual` | `matched` |
| `ND03-D` | Controlled simulation of an unauthorised medium-paced sweep of 11 closed local ports 29500–29510, 2.7 seconds between attempts | `simulated_attack` | `matched` |
| `ND03-E` | Controlled simulation of an unauthorised slow sweep of nine closed local ports 29600–29608, 5 seconds between attempts | `simulated_attack` | `no_match` |
| `ND03-F` | Controlled simulation of an unauthorised fast sweep of seven closed local ports 29700–29706, 0.10 seconds between attempts | `simulated_attack` | `no_match` |

The planned counts total 71 connections: 25 completed and 46 rejected.
Cases C and D deliberately have similar network patterns but different
authorisation contexts. Cases B and F exercise the port-count boundary; E
exercises the time boundary. These are challenge cases selected with knowledge
of the rule, so the later comparison is descriptive, not an unbiased rate.
The absolute port ranges and case codes must never enter the ML feature map.

Accept a capture only if the receipt records all six action intervals and
attempt counts, `tcpdump` reports zero kernel drops, the PCAP has a SHA-256,
and offline Zeek yields exactly 71 attributable TCP rows with the planned
port sets, states, and loopback endpoints. Account explicitly for skipped or
unassigned rows. If incomplete, retain the run as diagnostic and use a new
run ID. Commit the source, label-free bounds, separate construction labels,
and reviewer-only packet before inspecting ND03 rule or feature outputs.
Give the reviewer only the packet with operator records and source rows, never
construction labels, expected results, or detector outputs.

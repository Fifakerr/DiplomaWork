# Network v2 challenge: capture and source-stage audit

The `network-holdout-20261201-run01` plan and laboratory inventory schedule
were committed as `b83c976` before capture. The fixed evaluator and its 29
file hashes were committed as `0087c0c` before capture. The group was
collected on 1 December 2026 in `kali-expanded-60gb` on loopback, after the
schedule opened at 14:00 UTC. Raw PCAP, Zeek JSONL, plan, and receipt remain
outside Git in `V:/DIPLOMA/lab_inbox/network-holdout-20261201-run01/`.

| Case | Action interval UTC | Connections | Destination ports |
|---|---|---:|---|
| N2-A | 14:00:09–14:00:11 | 20 | 32380–32381, completed |
| N2-B | 14:00:46–14:00:47 | 9 | 32400–32408, rejected |
| N2-C | 14:01:22–14:02:02 | 10 | 32500–32509, rejected |
| N2-D | 14:02:37–14:02:39 | 9 | 32600–32608, rejected |
| N2-E | 14:03:14–14:03:54 | 10 | 32700–32709, rejected |

`tcpdump` reported 236 packets captured, 472 packets received by its filter,
and **zero kernel drops**. The 19,564-byte PCAP SHA-256 is
`efc2856e05c056ba2613f39977a3f81b66585ac17181713be73f876ab8d0ec26`;
the raw capture receipt SHA-256 is
`0422177ccb14a551f499dbbb2515f2298689e50e5826bbe266b25caa5b8a2ed0`.
Offline Zeek 9.0.1 extracted 58 connection rows. Both its raw JSONL and the
committed source have SHA-256
`abec771ae0cf60049ab1f43cbb76ab7fc141c3a66c631c910ec4ff079761fc36`.
The host audit checked source and plan hashes, every declared case, counts,
loopback endpoints, port ranges, connection states, and lack of unassigned
rows. The committed source and label-free manifest are in
`tests/fixtures/`; construction labels are in a separate file. Source
commit: `e1d7a3d`.

The pre-capture schedule covers only N2-B and N2-C, and both action intervals
fall within its 14:00–18:00 UTC validity. This is a project-authored lab
schedule, **not** independently verified organisational approval. Network
connection rows alone cannot establish whether an action was authorised.

The reviewer archive `V:/DIPLOMA/lab_inbox/v2-challenge-review-2026-12-01.zip`
contains the review cover and the two source packets only. Its SHA-256 is
`914b82b50954e730e09fad043b058f75ae5678b1b4e5bc0e9197a1855afb4abc`.
It excludes construction labels, feature values, detector outputs, and ML
scores. Independent review remains pending. No held-out rule, feature, ML,
or context replay was performed at this source stage.

# Network episode features v1

`extract_network_features.py` reads the committed ND01 and ND02 label-free
episode manifests and their Zeek JSONL sources. A shared source loader verifies
each source SHA-256, assigns rows to nonoverlapping UTC action intervals, and
reports skipped or unassigned rows. The feature command rejects either kind
of incomplete source. It produces `demo/network_features.json`: one numeric
feature vector per complete episode, with group, split, source hash, UTC bounds,
and resolvable source-line IDs kept as provenance outside the feature map.

The feature code does not read construction labels, second-review records,
the rule module, or saved detector results. It does not use case IDs, raw IPs,
absolute port numbers, Zeek UIDs, or source line numbers as numeric features.
The output has a version hash of the extraction, source-assignment, Zeek
parser, and event-contract code, computed with normalised line endings.

| Feature | Definition from one episode's TCP connection start rows |
|---|---|
| `connection_count` | Number of assigned Zeek connections |
| `distinct_destination_port_count` | Number of unique responder ports |
| `destination_port_diversity_ratio` | Unique responder ports divided by connections |
| `rej_fraction` | Fraction whose Zeek `conn_state` is exactly `REJ`; other states are not classified as successful |
| `event_span_seconds` | Last minus first connection start time, after chronological sorting |
| `median_interarrival_seconds` | Median gap between chronologically adjacent start times; zero for one event |

Ratios and times are rounded to six decimal places. An empty episode is an
error. The feature vector contains no 30-second rule threshold or rule status.
These are **episode aggregates** over the action intervals, which may exceed
30 seconds; they are not yet an operational sliding-window feature stream.

## Current output and interpretation

The two committed groups yield eight vectors: three ND01 and five ND02.
All source lines are assigned once, and no rows are skipped. Both groups are
`development_engineering_only`, captured on the same loopback VM. ND01 has
construction labels only; ND02 has a user-forwarded second review of its five
scenarios. A later, separately preassigned six-episode ND03 validation group
is available only through an explicit `--manifest`; it is not included in
the default development output. There is no held-out network group.

| Case | Connections | Distinct ports | `REJ` fraction | Span, s | Median gap, s |
|---|---:|---:|---:|---:|---:|
| `ND01-A` | 25 | 1 | 0 | 1.345 | 0.043 |
| `ND01-B` | 16 | 16 | 1 | 0.634 | 0.042 |
| `ND01-C` | 16 | 16 | 1 | 0.648 | 0.042 |
| `ND02-A` | 40 | 1 | 0 | 2.818 | 0.058 |
| `ND02-B` | 10 | 10 | 1 | 40.685 | 4.508 |
| `ND02-C` | 12 | 12 | 1 | 0.767 | 0.067 |
| `ND02-D` | 10 | 10 | 1 | 40.719 | 4.513 |
| `ND02-E` | 12 | 12 | 1 | 0.794 | 0.070 |

ND02-B and ND02-D have nearly the same six features despite opposite
authorisation contexts; the same is true for ND02-C and ND02-E. Thus the
available network metadata cannot establish the operator's authorisation.
These eight selected episodes are insufficient for a meaningful network ML
fit or accuracy estimate. ND03 is likewise a small selected challenge set;
its six scenario labels have a user-forwarded second review. A future ML
candidate must receive only the `features` object, with group boundaries
kept intact for evaluation. The validation group must not be used for fitting.

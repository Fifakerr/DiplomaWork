# Full published 14 February flow CSV audit

This extends the bounded feasibility check in
`CSE_CIC_IDS2018_SSH_FEASIBILITY_2026-11-22.md`. On 27 November 2026, the
public 14 February processed CSV was downloaded from the
[AWS Open Data bucket](https://registry.opendata.aws/cse-cic-ids2018/) to
ignored `lab_inbox/cse-cic-ids2018-2018-02-14-flows.raw.csv` on V:.
The 358,223,333-byte source has SHA-256
`acff8bc61376ee031d80878ee6099e0b1a87a1bd711d8068298421418c9f8147`.
The raw CSV is not committed. `audit_network_flow_source.py` streams it with
the Python standard library; the committed machine-readable output is
`tests/fixtures/cse_cic_ids2018_2018_02_14_flow_audit.json`.

The CSV has 80 header fields, 1,048,575 data rows, and no malformed-width
rows. The data-row count is exactly one less than [Excel's 1,048,576-row
worksheet limit](https://support.microsoft.com/en-us/excel/excel-specifications-and-limits).
That coincidence is a **truncation risk**, not proof that
records are missing. Five rows contain dates in January 1970 instead of the
expected 14 February 2018.

| Published label | All rows | Rows with destination port 22 |
|---|---:|---:|
| `Benign` | 667,626 | 322 |
| `FTP-BruteForce` | 193,360 | 0 |
| `SSH-Bruteforce` | 187,589 | 187,559 |

The remaining 30 `SSH-Bruteforce` rows have destination port 21. The CSV
contains no source IP, destination IP, or source port field. It therefore
cannot directly support the planned Zeek-style windows keyed by source and
destination, nor a defensible event-level join to our Kali SSH journals.
Filtering solely to port 22 leaves 187,559 SSH-labelled rows but just 322
benign rows; a naive row split would mix highly related flows and offer a
misleading evaluation.

All SSH-labelled timestamps show hours `02` or `03` (120,348 and 67,241
rows respectively). The [publisher's scenario table](https://www.unb.ca/cic/datasets/ids-2018.html)
places the 14 February SSH attack at 14:01–15:31. A 12-hour timestamp
conversion is plausible, but the CSV contains no AM/PM or UTC offset field,
and the convention is not independently verified. The first SSH-labelled
row is line 179,433 at `02:01:50`; the last is line 383,188 at `03:22:50`.
The CSV's last row is line 1,048,576 at `10:53:28` with label `Benign`.

**Decision:** retain this source as a separate, published flow-level
feasibility sample. Do not fit or score the first network window detector on
these labels yet, and do not combine its labels with authentication outcomes.
The next network data source should retain connection identities and an
unambiguous clock: a controlled PCAP replayed through Zeek, or a verified
raw PCAP slice from the publisher. New benign high-volume and simulated
anomaly episodes must be kept as complete capture groups, with scenario
records separate from detector output. The publisher's data must be cited
using the [AWS registry's citation guidance](https://registry.opendata.aws/cse-cic-ids2018/).

# CSE-CIC-IDS2018 SSH slice feasibility — 22 November 2026

## Source and scope

The [UNB dataset description](https://www.unb.ca/cic/datasets/ids-2018.html)
lists an SSH brute-force action on 14 February 2018, 14:01–15:31, from
`172.31.70.6` to `172.31.69.25`. The
[AWS Open Data registry](https://registry.opendata.aws/cse-cic-ids2018/)
identifies the public bucket as `cse-cic-ids2018` in `ca-central-1` and
states that anonymous access is available. The publisher's license requires
citing the dataset and linking to the AWS registry when redistributing it.

I used anonymous S3 `ListObjectsV2`, `HEAD`, and bounded HTTP `Range` requests.
No AWS CLI, service, analysis package, or full-day archive was installed or
downloaded. The inspected objects are:

| 14 February object | S3 key suffix | Object size |
|---|---|---:|
| System logs | `Original Network Traffic and Log data/Wednesday-14-02-2018/logs.zip` | 140,178,796 bytes |
| Packet captures | `Original Network Traffic and Log data/Wednesday-14-02-2018/pcap.zip` | 39,913,353,098 bytes |
| Processed flows | `Processed Traffic Data for ML Algorithms/Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv` | 358,223,333 bytes |

## Source checks

`logs.zip` has 449 ZIP members. Its `logs/U172.31.69.25` member is 16,678
compressed bytes and 94,800 uncompressed bytes. I extracted only this member
to ignored `lab_inbox/cse-cic-ids2018-2018-02-14-U172.31.69.25.raw`.
Its SHA-256 is
`F2FBB2C600A77FC79C90F313BFB42272E6265DCBA5F7DD27B860B9DFBFFB90EE`;
the 939-line file matches the ZIP member's uncompressed length and CRC-32
`30E1D9FF`. It contains no literal `sshd`, `Failed password`, or
`Accepted password` lines. The archive's six Linux members are named
`logs/U172.31.69.*`, rather than separate `auth.log` files. This observation
applies to the inspected archive, not to every possible host log in the
dataset.

`pcap.zip` has 450 ZIP members. The victim member
`pcap/UCAP172.31.69.25` is 419,348,396 compressed bytes and 852,795,392
uncompressed bytes. A 128 KiB compressed prefix expands to a valid classic
PCAP header (Ethernet link type); its first packet timestamp is
`2018-02-14T12:30:38Z`. I did not download or process the full victim capture.

The processed CSV has 80 columns beginning `Dst Port`, `Protocol`,
`Timestamp` and ending `Label`. It has no `Flow ID`, source or destination IP,
or source port column. Five 128 KiB byte-range samples were inspected;
one quarter-file sample included rows with `Dst Port=22`, `Protocol=6`, and
`Label=SSH-Bruteforce`. A sampled row had timestamp
`14/02/2018 03:09:41`, whereas the publisher's stated attack interval is
14:01–15:31. This may reflect a clock or formatting convention, but that
mapping has not been verified. The official page describes IP columns in
CICFlowMeter output generally; they are absent from this specific published
processed CSV header.

## Decision

The day is a plausible **flow-level network classification** source because
the processed CSV includes publisher-assigned `SSH-Bruteforce` labels. It is
not a drop-in source for our current SSH password-failures-then-success rule:
the inspected victim log lacks SSH authentication outcomes, while the CSV
does not identify the account, the source/destination IP pair, or a source
log line. The available small slice cannot prove an authentication-to-flow
join or a complete labeled benign/attack episode. No data from this dataset
was entered into `episodes_manifest.json`, `scenario_labels.json`, or
`evaluation_register.json`; no detector or model was changed.

Before using this dataset for a combined SSH/network episode, establish the
CSV time convention and a reproducible mapping to a raw PCAP flow and the
publisher's attack schedule. If that cannot be shown, treat its flow labels
as a separate network case and keep the Kali SSH evidence separate. Avoid
claiming combined-detector accuracy from this slice.

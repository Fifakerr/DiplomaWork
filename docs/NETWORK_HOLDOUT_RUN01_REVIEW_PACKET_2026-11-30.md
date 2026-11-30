# Independent review packet: network hold-out 01

Give the reviewer only this packet. It contains the operator record and original Zeek connection rows, without construction labels, features, rule outputs, or ML scores. All endpoints are 127.0.0.1. The operator record establishes authorisation context; network rows alone do not.

Zeek source SHA-256: `a430df7b526094151320d351c781f908edac223d604448323136c78f658c4eec`. PCAP SHA-256: `6b16fc14c1aede656b44d21bea024ec07471ec3f72ea6368badb3097498b4745`. Each L-number is a line in the exact JSONL source. `SF` means a completed connection; `REJ` means a rejected connection.

For each case return one of `benign`, `benign_unusual`, `simulated_attack`, or `uncertain`; a short basis; reviewer ID; and completion time UTC. Use `uncertain` if the record and rows disagree.

## Case NH01-A

Operator record: Authorised connections to two temporary local services.

Recorded action interval: `2026-11-30T13:28:16Z` through `2026-11-30T13:28:16Z`.

```text
line  UTC time          origin port -> destination port  state
L1    13:28:16.190      43618 -> 30980  SF
L2    13:28:16.235      40614 -> 30981  SF
L3    13:28:16.277      43624 -> 30980  SF
L4    13:28:16.319      40628 -> 30981  SF
L5    13:28:16.361      43626 -> 30980  SF
L6    13:28:16.404      40636 -> 30981  SF
L7    13:28:16.445      43630 -> 30980  SF
L8    13:28:16.487      40642 -> 30981  SF
L9    13:28:16.530      43640 -> 30980  SF
L10   13:28:16.571      40658 -> 30981  SF
L11   13:28:16.612      43642 -> 30980  SF
L12   13:28:16.653      40664 -> 30981  SF
L13   13:28:16.696      43656 -> 30980  SF
L14   13:28:16.738      40672 -> 30981  SF
L15   13:28:16.781      43672 -> 30980  SF
L16   13:28:16.825      40684 -> 30981  SF
L17   13:28:16.866      43674 -> 30980  SF
L18   13:28:16.906      40700 -> 30981  SF
```


## Case NH01-B

Operator record: Authorised fast inventory of six consecutive closed local ports.

Recorded action interval: `2026-11-30T13:28:51Z` through `2026-11-30T13:28:52Z`.

```text
line  UTC time          origin port -> destination port  state
L19   13:28:51.950      50906 -> 31000  REJ
L20   13:28:52.053      43260 -> 31001  REJ
L21   13:28:52.155      55852 -> 31002  REJ
L22   13:28:52.256      35688 -> 31003  REJ
L23   13:28:52.358      43882 -> 31004  REJ
L24   13:28:52.460      51522 -> 31005  REJ
```


## Case NH01-C

Operator record: Authorised fast inventory of nine consecutive closed local ports.

Recorded action interval: `2026-11-30T13:29:27Z` through `2026-11-30T13:29:28Z`.

```text
line  UTC time          origin port -> destination port  state
L25   13:29:27.564      57406 -> 31100  REJ
L26   13:29:27.665      59754 -> 31101  REJ
L27   13:29:27.777      40186 -> 31102  REJ
L28   13:29:27.878      34266 -> 31103  REJ
L29   13:29:27.980      43924 -> 31104  REJ
L30   13:29:28.081      41794 -> 31105  REJ
L31   13:29:28.182      47128 -> 31106  REJ
L32   13:29:28.285      43382 -> 31107  REJ
L33   13:29:28.385      35514 -> 31108  REJ
```


## Case NH01-D

Operator record: Controlled simulation of an unauthorised fast sweep of six closed local ports.

Recorded action interval: `2026-11-30T13:30:03Z` through `2026-11-30T13:30:04Z`.

```text
line  UTC time          origin port -> destination port  state
L34   13:30:03.492      39016 -> 31200  REJ
L35   13:30:03.593      48010 -> 31201  REJ
L36   13:30:03.696      35648 -> 31202  REJ
L37   13:30:03.797      40974 -> 31203  REJ
L38   13:30:03.899      52732 -> 31204  REJ
L39   13:30:04.001      41664 -> 31205  REJ
```


## Case NH01-E

Operator record: Controlled simulation of an unauthorised fast sweep of nine closed local ports.

Recorded action interval: `2026-11-30T13:30:39Z` through `2026-11-30T13:30:40Z`.

```text
line  UTC time          origin port -> destination port  state
L48   13:30:39.106      36114 -> 31300  REJ
L47   13:30:39.207      43780 -> 31301  REJ
L46   13:30:39.308      43126 -> 31302  REJ
L45   13:30:39.409      35018 -> 31303  REJ
L44   13:30:39.513      38702 -> 31304  REJ
L43   13:30:39.619      56614 -> 31305  REJ
L42   13:30:39.721      35636 -> 31306  REJ
L41   13:30:39.824      58210 -> 31307  REJ
L40   13:30:39.925      40494 -> 31308  REJ
```


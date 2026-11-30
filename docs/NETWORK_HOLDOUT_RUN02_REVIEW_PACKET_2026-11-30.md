# Independent review packet: network hold-out 02

Give the reviewer only this packet. It contains the operator record and original Zeek connection rows, without construction labels, features, rule outputs, or ML scores. All endpoints are 127.0.0.1. The operator record establishes authorisation context; network rows alone do not.

Zeek source SHA-256: `fecbe5e7c2a0dfaf43b6620cceb6ceafc95f5ac8c67c3b9667a3c1a3ddb59a48`. PCAP SHA-256: `9852875d91d00e00a2e294f72cf652c50d38a99fb1890746497115380e523ccc`. Each L-number is a line in the exact JSONL source. `SF` means a completed connection; `REJ` means a rejected connection.

For each case return one of `benign`, `benign_unusual`, `simulated_attack`, or `uncertain`; a short basis; reviewer ID; and completion time UTC. Use `uncertain` if the record and rows disagree.

## Case NH02-A

Operator record: Authorised connections to two temporary local services.

Recorded action interval: `2026-11-30T13:31:17Z` through `2026-11-30T13:31:17Z`.

```text
line  UTC time          origin port -> destination port  state
L1    13:31:17.026      39432 -> 31480  SF
L2    13:31:17.073      52192 -> 31481  SF
L3    13:31:17.115      39436 -> 31480  SF
L4    13:31:17.160      52202 -> 31481  SF
L5    13:31:17.204      39446 -> 31480  SF
L6    13:31:17.245      52210 -> 31481  SF
L7    13:31:17.286      39458 -> 31480  SF
L8    13:31:17.328      52214 -> 31481  SF
L9    13:31:17.369      39460 -> 31480  SF
L10   13:31:17.410      52216 -> 31481  SF
L11   13:31:17.451      39474 -> 31480  SF
L12   13:31:17.492      52230 -> 31481  SF
L13   13:31:17.533      39484 -> 31480  SF
L14   13:31:17.575      52246 -> 31481  SF
L15   13:31:17.616      39486 -> 31480  SF
L16   13:31:17.657      52248 -> 31481  SF
L17   13:31:17.698      39498 -> 31480  SF
L18   13:31:17.740      52252 -> 31481  SF
L19   13:31:17.781      39504 -> 31480  SF
L20   13:31:17.823      52260 -> 31481  SF
L21   13:31:17.863      39506 -> 31480  SF
L22   13:31:17.904      52268 -> 31481  SF
```


## Case NH02-B

Operator record: Authorised slow inventory of ten consecutive closed local ports.

Recorded action interval: `2026-11-30T13:31:52Z` through `2026-11-30T13:32:32Z`.

```text
line  UTC time          origin port -> destination port  state
L23   13:31:52.948      43730 -> 31500  REJ
L24   13:31:56.950      58208 -> 31501  REJ
L25   13:32:00.951      34548 -> 31502  REJ
L26   13:32:04.953      45608 -> 31503  REJ
L27   13:32:08.954      58112 -> 31504  REJ
L28   13:32:12.956      52624 -> 31505  REJ
L29   13:32:16.957      38720 -> 31506  REJ
L30   13:32:20.959      54070 -> 31507  REJ
L31   13:32:24.960      42726 -> 31508  REJ
L32   13:32:28.960      39146 -> 31509  REJ
```


## Case NH02-C

Operator record: Authorised medium-paced inventory of seven consecutive closed local ports.

Recorded action interval: `2026-11-30T13:33:07Z` through `2026-11-30T13:33:26Z`.

```text
line  UTC time          origin port -> destination port  state
L33   13:33:07.962      52118 -> 31600  REJ
L34   13:33:10.663      52346 -> 31601  REJ
L35   13:33:13.366      40874 -> 31602  REJ
L36   13:33:16.067      48280 -> 31603  REJ
L37   13:33:18.769      48608 -> 31604  REJ
L38   13:33:21.471      49982 -> 31605  REJ
L39   13:33:24.173      48908 -> 31606  REJ
```


## Case NH02-D

Operator record: Controlled simulation of an unauthorised medium-paced sweep of seven closed local ports.

Recorded action interval: `2026-11-30T13:34:01Z` through `2026-11-30T13:34:20Z`.

```text
line  UTC time          origin port -> destination port  state
L40   13:34:01.880      37348 -> 31700  REJ
L41   13:34:04.581      39792 -> 31701  REJ
L42   13:34:07.284      58046 -> 31702  REJ
L43   13:34:09.986      43838 -> 31703  REJ
L44   13:34:12.686      59932 -> 31704  REJ
L45   13:34:15.395      57614 -> 31705  REJ
L46   13:34:18.096      42226 -> 31706  REJ
```


## Case NH02-E

Operator record: Controlled simulation of an unauthorised slow sweep of ten closed local ports.

Recorded action interval: `2026-11-30T13:34:55Z` through `2026-11-30T13:35:35Z`.

```text
line  UTC time          origin port -> destination port  state
L47   13:34:55.801      39312 -> 31800  REJ
L48   13:34:59.805      46590 -> 31801  REJ
L49   13:35:03.808      58002 -> 31802  REJ
L50   13:35:07.810      36022 -> 31803  REJ
L51   13:35:11.812      52622 -> 31804  REJ
L52   13:35:15.813      58154 -> 31805  REJ
L53   13:35:19.813      52634 -> 31806  REJ
L54   13:35:23.814      53602 -> 31807  REJ
L56   13:35:27.815      52236 -> 31808  REJ
L55   13:35:31.816      48366 -> 31809  REJ
```


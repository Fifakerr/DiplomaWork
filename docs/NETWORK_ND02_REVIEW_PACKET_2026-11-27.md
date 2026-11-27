# ND02 independent network review packet

Give the reviewer **only this packet**. It contains operator records and a
source-line extract of Zeek `conn.log`, without construction labels or
detector outputs. The capture occurred on 27 November 2026 in an authorised
Kali lab. Both connection endpoints are the VM's `127.0.0.1`; no external
host was contacted. The PCAP and full Zeek source are retained separately.

Zeek source SHA-256: `3cde157de05577ab9ac9180cc22fc3afaf28f57adc4405d134a9cd9a62b73d83`. PCAP SHA-256:
`35d11d027340ea4ad8989ce3ec683d15d51fae34b913bc308bf66262cc36e992`. Each `L<number>` below is that numbered line
in the 84-line JSONL source. Rows below are sorted by UTC event time;
line references point to the original Zeek source order. `SF` denotes a completed
connection and `REJ` a rejected connection. The operator record gives the
action and authorisation context; the connection rows only show network
behaviour. Do not infer authorisation solely from port counts or pace.

For **each** case, return the case code, one label from `benign`,
`benign_unusual`, `simulated_attack`, or `uncertain`, a short basis,
reviewer ID, and completion time in UTC. Use `uncertain` if the operator
record and Zeek rows disagree or intent is unclear. `benign_unusual` means
an authorised action that resembles suspicious behaviour.

## Case ND02-A

Operator record: An authorised lab user repeatedly connected to a temporary local service and sent one byte per connection.

Recorded action interval: `2026-11-27T12:10:44Z` through `2026-11-27T12:10:47Z`.

```text
line  UTC time          origin port -> destination port  state
L1    12:10:44.183      52696 -> 28380                  SF
L2    12:10:44.249      52700 -> 28380                  SF
L3    12:10:44.352      52708 -> 28380                  SF
L4    12:10:44.439      52720 -> 28380                  SF
L5    12:10:44.504      52726 -> 28380                  SF
L6    12:10:44.585      52732 -> 28380                  SF
L7    12:10:44.679      52738 -> 28380                  SF
L8    12:10:44.748      52746 -> 28380                  SF
L9    12:10:44.806      52748 -> 28380                  SF
L10   12:10:44.867      52764 -> 28380                  SF
L11   12:10:44.915      52772 -> 28380                  SF
L12   12:10:44.964      52780 -> 28380                  SF
L13   12:10:45.018      52796 -> 28380                  SF
L14   12:10:45.113      52808 -> 28380                  SF
L15   12:10:45.172      52812 -> 28380                  SF
L16   12:10:45.229      52822 -> 28380                  SF
L17   12:10:45.271      52834 -> 28380                  SF
L18   12:10:45.337      52844 -> 28380                  SF
L19   12:10:45.383      52854 -> 28380                  SF
L20   12:10:45.452      52862 -> 28380                  SF
L21   12:10:45.494      52878 -> 28380                  SF
L22   12:10:45.563      52880 -> 28380                  SF
L23   12:10:45.670      52896 -> 28380                  SF
L24   12:10:45.714      52906 -> 28380                  SF
L25   12:10:45.768      52910 -> 28380                  SF
L26   12:10:45.818      52926 -> 28380                  SF
L27   12:10:45.876      52934 -> 28380                  SF
L28   12:10:45.917      52938 -> 28380                  SF
L29   12:10:45.958      52946 -> 28380                  SF
L30   12:10:46.332      52948 -> 28380                  SF
L31   12:10:46.394      52954 -> 28380                  SF
L32   12:10:46.435      52958 -> 28380                  SF
L33   12:10:46.498      52966 -> 28380                  SF
L34   12:10:46.541      52982 -> 28380                  SF
L35   12:10:46.723      52990 -> 28380                  SF
L36   12:10:46.775      53004 -> 28380                  SF
L37   12:10:46.853      53006 -> 28380                  SF
L38   12:10:46.900      53016 -> 28380                  SF
L39   12:10:46.958      53024 -> 28380                  SF
L40   12:10:47.001      53040 -> 28380                  SF
```

## Case ND02-B

Operator record: The lab operator conducted an authorised inventory of ten closed local ports, pausing between attempts.

Recorded action interval: `2026-11-27T12:11:22Z` through `2026-11-27T12:12:07Z`.

```text
line  UTC time          origin port -> destination port  state
L41   12:11:22.071      51252 -> 28400                  REJ
L42   12:11:26.585      39298 -> 28401                  REJ
L43   12:11:31.094      35374 -> 28402                  REJ
L44   12:11:35.605      33104 -> 28403                  REJ
L45   12:11:40.237      50430 -> 28404                  REJ
L46   12:11:44.747      48450 -> 28405                  REJ
L47   12:11:49.249      48238 -> 28406                  REJ
L48   12:11:53.751      42486 -> 28407                  REJ
L49   12:11:58.252      54234 -> 28408                  REJ
L50   12:12:02.757      33188 -> 28409                  REJ
```

## Case ND02-C

Operator record: The lab operator conducted an authorised inventory of twelve closed local ports in a short burst.

Recorded action interval: `2026-11-27T12:12:42Z` through `2026-11-27T12:12:43Z`.

```text
line  UTC time          origin port -> destination port  state
L51   12:12:42.355      32770 -> 28500                  REJ
L52   12:12:42.422      56562 -> 28501                  REJ
L53   12:12:42.484      52694 -> 28502                  REJ
L54   12:12:42.581      54748 -> 28503                  REJ
L55   12:12:42.647      56608 -> 28504                  REJ
L56   12:12:42.710      33674 -> 28505                  REJ
L57   12:12:42.781      38084 -> 28506                  REJ
L58   12:12:42.847      33596 -> 28507                  REJ
L59   12:12:42.911      47360 -> 28508                  REJ
L60   12:12:42.980      52560 -> 28509                  REJ
L61   12:12:43.053      45500 -> 28510                  REJ
L62   12:12:43.123      54334 -> 28511                  REJ
```

## Case ND02-D

Operator record: The operator conducted a controlled training exercise imitating an unauthorised slow port sweep. No external system was targeted.

Recorded action interval: `2026-11-27T12:13:18Z` through `2026-11-27T12:14:03Z`.

```text
line  UTC time          origin port -> destination port  state
L63   12:13:18.198      41996 -> 28600                  REJ
L64   12:13:22.715      37478 -> 28601                  REJ
L65   12:13:27.224      50960 -> 28602                  REJ
L66   12:13:31.740      33532 -> 28603                  REJ
L67   12:13:36.261      52860 -> 28604                  REJ
L68   12:13:40.881      38662 -> 28605                  REJ
L69   12:13:45.395      46692 -> 28606                  REJ
L70   12:13:49.902      34006 -> 28607                  REJ
L71   12:13:54.408      56544 -> 28608                  REJ
L72   12:13:58.917      37822 -> 28609                  REJ
```

## Case ND02-E

Operator record: The operator conducted a controlled training exercise imitating an unauthorised fast port sweep. No external system was targeted.

Recorded action interval: `2026-11-27T12:14:38Z` through `2026-11-27T12:14:39Z`.

```text
line  UTC time          origin port -> destination port  state
L84   12:14:38.437      41048 -> 28700                  REJ
L83   12:14:38.499      53552 -> 28701                  REJ
L82   12:14:38.561      38604 -> 28702                  REJ
L80   12:14:38.639      47384 -> 28703                  REJ
L79   12:14:38.709      41474 -> 28704                  REJ
L78   12:14:38.779      59680 -> 28705                  REJ
L77   12:14:38.860      37720 -> 28706                  REJ
L76   12:14:38.939      58216 -> 28707                  REJ
L75   12:14:39.031      46926 -> 28708                  REJ
L81   12:14:39.101      39204 -> 28709                  REJ
L74   12:14:39.162      56530 -> 28710                  REJ
L73   12:14:39.231      33614 -> 28711                  REJ
```

## Reviewer response

| Case | Label | Short basis | Reviewer ID | Completed UTC |
|---|---|---|---|---|
| `ND02-A` |  |  |  |  |
| `ND02-B` |  |  |  |  |
| `ND02-C` |  |  |  |  |
| `ND02-D` |  |  |  |  |
| `ND02-E` |  |  |  |  |

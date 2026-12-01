# Independent review packet: network hold-out 01

Give the reviewer only this packet. It contains the operator record and original Zeek connection rows, without construction labels, features, rule outputs, or ML scores. All endpoints are 127.0.0.1. The operator record establishes authorisation context; network rows alone do not.

Zeek source SHA-256: `abec771ae0cf60049ab1f43cbb76ab7fc141c3a66c631c910ec4ff079761fc36`. PCAP SHA-256: `efc2856e05c056ba2613f39977a3f81b66585ac17181713be73f876ab8d0ec26`. Each L-number is a line in the exact JSONL source. `SF` means a completed connection; `REJ` means a rejected connection.

For each case return one of `benign`, `benign_unusual`, `simulated_attack`, or `uncertain`; a short basis; reviewer ID; and completion time UTC. Use `uncertain` if the record and rows disagree.

Pre-capture project laboratory schedule (not independent organisational approval):

```json
{
  "schema_version": 1,
  "purpose": "Project-authored, pre-capture laboratory inventory schedule; not an organisational change ticket or independently verified authorisation",
  "prepared_at_utc": "2026-12-01T12:47:50Z",
  "approvals": [
    {
      "schema_version": 1,
      "context_id": "CTX-V2-FAST",
      "source_ref": "lab-schedule:CTX-V2-FAST",
      "approved_by": "project-lab-operator",
      "valid_from_utc": "2026-12-01T14:00:00Z",
      "valid_until_utc": "2026-12-01T18:00:00Z",
      "orig_ip": "127.0.0.1",
      "resp_ip": "127.0.0.1",
      "port_low": 32400,
      "port_high": 32408
    },
    {
      "schema_version": 1,
      "context_id": "CTX-V2-SLOW",
      "source_ref": "lab-schedule:CTX-V2-SLOW",
      "approved_by": "project-lab-operator",
      "valid_from_utc": "2026-12-01T14:00:00Z",
      "valid_until_utc": "2026-12-01T18:00:00Z",
      "orig_ip": "127.0.0.1",
      "resp_ip": "127.0.0.1",
      "port_low": 32500,
      "port_high": 32509
    }
  ]
}
```

## Case N2-A

Operator record: Authorised connections to two temporary loopback services.

Recorded action interval: `2026-12-01T14:00:09Z` through `2026-12-01T14:00:11Z`.

```text
line  UTC time          origin port -> destination port  state
L1    14:00:09.708      54836 -> 32380  SF
L2    14:00:09.755      45230 -> 32381  SF
L3    14:00:09.797      54842 -> 32380  SF
L4    14:00:09.882      45234 -> 32381  SF
L5    14:00:09.936      54846 -> 32380  SF
L6    14:00:10.019      45250 -> 32381  SF
L7    14:00:10.097      54860 -> 32380  SF
L8    14:00:10.158      45252 -> 32381  SF
L9    14:00:10.225      54870 -> 32380  SF
L10   14:00:10.274      45264 -> 32381  SF
L11   14:00:10.353      54876 -> 32380  SF
L12   14:00:10.403      45278 -> 32381  SF
L13   14:00:10.450      54878 -> 32380  SF
L14   14:00:10.516      45292 -> 32381  SF
L15   14:00:10.558      54880 -> 32380  SF
L16   14:00:10.602      45304 -> 32381  SF
L17   14:00:10.643      54894 -> 32380  SF
L18   14:00:10.687      45312 -> 32381  SF
L19   14:00:10.729      54904 -> 32380  SF
L20   14:00:10.779      45324 -> 32381  SF
```


## Case N2-B

Operator record: Authorised fast inventory of ports 32400-32408, covered by predeclared lab schedule CTX-V2-FAST.

Recorded action interval: `2026-12-01T14:00:46Z` through `2026-12-01T14:00:47Z`.

```text
line  UTC time          origin port -> destination port  state
L21   14:00:46.319      41636 -> 32400  REJ
L22   14:00:46.428      35210 -> 32401  REJ
L23   14:00:46.561      40770 -> 32402  REJ
L24   14:00:46.665      60564 -> 32403  REJ
L25   14:00:46.792      59452 -> 32404  REJ
L26   14:00:47.333      52718 -> 32405  REJ
L27   14:00:47.451      52964 -> 32406  REJ
L28   14:00:47.605      33930 -> 32407  REJ
L29   14:00:47.734      50978 -> 32408  REJ
```


## Case N2-C

Operator record: Authorised slow inventory of ports 32500-32509, covered by predeclared lab schedule CTX-V2-SLOW.

Recorded action interval: `2026-12-01T14:01:22Z` through `2026-12-01T14:02:02Z`.

```text
line  UTC time          origin port -> destination port  state
L30   14:01:22.866      44290 -> 32500  REJ
L31   14:01:26.867      45306 -> 32501  REJ
L32   14:01:30.879      56888 -> 32502  REJ
L33   14:01:34.888      54878 -> 32503  REJ
L34   14:01:38.894      59650 -> 32504  REJ
L35   14:01:42.897      36224 -> 32505  REJ
L36   14:01:46.903      60406 -> 32506  REJ
L37   14:01:50.904      58462 -> 32507  REJ
L38   14:01:54.922      38856 -> 32508  REJ
L39   14:01:58.934      45834 -> 32509  REJ
```


## Case N2-D

Operator record: Controlled simulation of an unscheduled fast sweep of ports 32600-32608.

Recorded action interval: `2026-12-01T14:02:37Z` through `2026-12-01T14:02:39Z`.

```text
line  UTC time          origin port -> destination port  state
L40   14:02:37.975      47260 -> 32600  REJ
L41   14:02:38.089      39850 -> 32601  REJ
L42   14:02:38.204      43870 -> 32602  REJ
L43   14:02:38.310      50532 -> 32603  REJ
L44   14:02:38.417      33946 -> 32604  REJ
L45   14:02:38.521      34348 -> 32605  REJ
L46   14:02:38.625      33996 -> 32606  REJ
L47   14:02:38.887      39352 -> 32607  REJ
L48   14:02:39.010      32898 -> 32608  REJ
```


## Case N2-E

Operator record: Controlled simulation of an unscheduled slow sweep of ports 32700-32709.

Recorded action interval: `2026-12-01T14:03:14Z` through `2026-12-01T14:03:54Z`.

```text
line  UTC time          origin port -> destination port  state
L49   14:03:14.117      49692 -> 32700  REJ
L50   14:03:18.123      43578 -> 32701  REJ
L51   14:03:22.125      36980 -> 32702  REJ
L52   14:03:26.220      43294 -> 32703  REJ
L53   14:03:30.226      52404 -> 32704  REJ
L54   14:03:34.227      33674 -> 32705  REJ
L55   14:03:38.229      50610 -> 32706  REJ
L56   14:03:42.238      38950 -> 32707  REJ
L58   14:03:46.245      56144 -> 32708  REJ
L57   14:03:50.251      58002 -> 32709  REJ
```

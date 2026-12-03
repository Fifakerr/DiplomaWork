# Independent review packet: network-dev-20261203-run01

Give the reviewer only this packet. It contains source rows, operator records, and the pre-capture project laboratory schedule, without construction labels, detector outputs, or features. Network rows alone cannot prove authorisation. `SF` is a completed connection; `REJ` is a rejected one.

Zeek source SHA-256: `06d2c21e84adffea7982f8bcebbbef3ab38be625e4ce76e08612113aa652104a`. PCAP SHA-256: `45f9bf461043dbf03b6a89e3ed71d4c66d96b0a1451e47a099f5faa0023b7e3b`. Each L-number resolves to the committed JSONL source.

For each case return an intent label (`benign`, `benign_unusual`, `simulated_attack`, or `uncertain`), a short basis with line references, reviewer ID, and actual UTC completion time.

Project schedule (not organisational approval):

```json
{
  "schema_version": 1,
  "purpose": "Project-authored pre-capture laboratory inventory schedule; not independent organisational authorisation",
  "prepared_at_utc": "2026-12-03T12:02:35Z",
  "approvals": [
    {
      "schema_version": 1,
      "context_id": "NET-CTX-D1-2",
      "source_ref": "lab-schedule:NET-CTX-D1-2",
      "approved_by": "project-lab-operator",
      "valid_from_utc": "2026-12-03T14:27:00Z",
      "valid_until_utc": "2026-12-03T14:28:00Z",
      "orig_ip": "127.0.0.1",
      "resp_ip": "127.0.0.1",
      "port_low": 33100,
      "port_high": 33105
    },
    {
      "schema_version": 1,
      "context_id": "NET-CTX-D1-4",
      "source_ref": "lab-schedule:NET-CTX-D1-4",
      "approved_by": "project-lab-operator",
      "valid_from_utc": "2026-12-03T14:31:00Z",
      "valid_until_utc": "2026-12-03T14:32:00Z",
      "orig_ip": "127.0.0.1",
      "resp_ip": "127.0.0.1",
      "port_low": 33300,
      "port_high": 33306
    },
    {
      "schema_version": 1,
      "context_id": "NET-CTX-D2-2",
      "source_ref": "lab-schedule:NET-CTX-D2-2",
      "approved_by": "project-lab-operator",
      "valid_from_utc": "2026-12-03T14:38:00Z",
      "valid_until_utc": "2026-12-03T14:39:00Z",
      "orig_ip": "127.0.0.1",
      "resp_ip": "127.0.0.1",
      "port_low": 33600,
      "port_high": 33608
    },
    {
      "schema_version": 1,
      "context_id": "NET-CTX-D2-4",
      "source_ref": "lab-schedule:NET-CTX-D2-4",
      "approved_by": "project-lab-operator",
      "valid_from_utc": "2026-12-03T14:42:00Z",
      "valid_until_utc": "2026-12-03T14:43:00Z",
      "orig_ip": "127.0.0.1",
      "resp_ip": "127.0.0.1",
      "port_low": 33800,
      "port_high": 33807
    }
  ]
}
```

## V3ND1-A

Operator record: Authorised ordinary connections to two temporary loopback services.

Action interval: `2026-12-03T14:25:00.001633Z` to `2026-12-03T14:25:01.457067Z`.

```text
L1: 2026-12-03T14:25:00.029154Z 48476 -> 33080 SF
L2: 2026-12-03T14:25:00.101441Z 42326 -> 33081 SF
L3: 2026-12-03T14:25:00.147113Z 48486 -> 33080 SF
L4: 2026-12-03T14:25:00.220627Z 42328 -> 33081 SF
L5: 2026-12-03T14:25:00.282825Z 48498 -> 33080 SF
L6: 2026-12-03T14:25:00.325472Z 42336 -> 33081 SF
L7: 2026-12-03T14:25:00.367478Z 48502 -> 33080 SF
L8: 2026-12-03T14:25:00.411662Z 42338 -> 33081 SF
L9: 2026-12-03T14:25:00.455910Z 48510 -> 33080 SF
L10: 2026-12-03T14:25:00.500153Z 42352 -> 33081 SF
L11: 2026-12-03T14:25:00.552288Z 48524 -> 33080 SF
L12: 2026-12-03T14:25:00.604568Z 42362 -> 33081 SF
L13: 2026-12-03T14:25:00.650826Z 48534 -> 33080 SF
L14: 2026-12-03T14:25:00.692634Z 42370 -> 33081 SF
L15: 2026-12-03T14:25:00.734641Z 48544 -> 33080 SF
L16: 2026-12-03T14:25:00.776885Z 42378 -> 33081 SF
L17: 2026-12-03T14:25:00.818066Z 48560 -> 33080 SF
L18: 2026-12-03T14:25:00.859841Z 42380 -> 33081 SF
L19: 2026-12-03T14:25:00.901342Z 48572 -> 33080 SF
L20: 2026-12-03T14:25:00.943234Z 42396 -> 33081 SF
L21: 2026-12-03T14:25:00.984140Z 48584 -> 33080 SF
L22: 2026-12-03T14:25:01.027670Z 42408 -> 33081 SF
L23: 2026-12-03T14:25:01.068985Z 48600 -> 33080 SF
L24: 2026-12-03T14:25:01.110359Z 42420 -> 33081 SF
L25: 2026-12-03T14:25:01.151513Z 48608 -> 33080 SF
L26: 2026-12-03T14:25:01.192854Z 42436 -> 33081 SF
L27: 2026-12-03T14:25:01.234126Z 48612 -> 33080 SF
L28: 2026-12-03T14:25:01.289027Z 42444 -> 33081 SF
L29: 2026-12-03T14:25:01.347335Z 48624 -> 33080 SF
L30: 2026-12-03T14:25:01.416283Z 42446 -> 33081 SF
```


## V3ND1-B

Operator record: Authorised laboratory inventory of consecutive closed loopback ports.

Action interval: `2026-12-03T14:27:00.001689Z` to `2026-12-03T14:27:00.490879Z`.

```text
L31: 2026-12-03T14:27:00.003465Z 46412 -> 33100 REJ
L32: 2026-12-03T14:27:00.085626Z 58560 -> 33101 REJ
L33: 2026-12-03T14:27:00.166992Z 43264 -> 33102 REJ
L34: 2026-12-03T14:27:00.247729Z 57044 -> 33103 REJ
L35: 2026-12-03T14:27:00.329060Z 33444 -> 33104 REJ
L36: 2026-12-03T14:27:00.410566Z 60920 -> 33105 REJ
```


## V3ND1-C

Operator record: Controlled simulation of an unscheduled, unauthorised loopback port sweep.

Action interval: `2026-12-03T14:29:00.003766Z` to `2026-12-03T14:29:00.523792Z`.

```text
L37: 2026-12-03T14:29:00.011715Z 35052 -> 33200 REJ
L38: 2026-12-03T14:29:00.093736Z 57994 -> 33201 REJ
L39: 2026-12-03T14:29:00.179149Z 41722 -> 33202 REJ
L40: 2026-12-03T14:29:00.275891Z 45154 -> 33203 REJ
L41: 2026-12-03T14:29:00.357733Z 43748 -> 33204 REJ
L42: 2026-12-03T14:29:00.441581Z 36546 -> 33205 REJ
```


## V3ND1-D

Operator record: Authorised laboratory inventory of consecutive closed loopback ports.

Action interval: `2026-12-03T14:31:00.001452Z` to `2026-12-03T14:31:17.511995Z`.

```text
L43: 2026-12-03T14:31:00.002900Z 39392 -> 33300 REJ
L44: 2026-12-03T14:31:02.504497Z 44734 -> 33301 REJ
L45: 2026-12-03T14:31:05.005877Z 43046 -> 33302 REJ
L46: 2026-12-03T14:31:07.507060Z 57240 -> 33303 REJ
L47: 2026-12-03T14:31:10.008201Z 35270 -> 33304 REJ
L48: 2026-12-03T14:31:12.509088Z 48696 -> 33305 REJ
L49: 2026-12-03T14:31:15.011120Z 42362 -> 33306 REJ
```


## V3ND1-E

Operator record: Controlled simulation of an unscheduled, unauthorised loopback port sweep.

Action interval: `2026-12-03T14:33:00.001044Z` to `2026-12-03T14:33:17.511372Z`.

```text
L50: 2026-12-03T14:33:00.001839Z 47614 -> 33400 REJ
L51: 2026-12-03T14:33:02.503012Z 54102 -> 33401 REJ
L52: 2026-12-03T14:33:05.005403Z 44762 -> 33402 REJ
L53: 2026-12-03T14:33:07.507015Z 45946 -> 33403 REJ
L54: 2026-12-03T14:33:10.009077Z 33484 -> 33404 REJ
L56: 2026-12-03T14:33:12.509998Z 56984 -> 33405 REJ
L55: 2026-12-03T14:33:15.010867Z 56206 -> 33406 REJ
```


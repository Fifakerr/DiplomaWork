# Independent review packet: network-dev-20261203-run03

Give the reviewer only this packet. It contains source rows, operator records, and the pre-capture project laboratory schedule, without construction labels, detector outputs, or features. Network rows alone cannot prove authorisation. `SF` is a completed connection; `REJ` is a rejected one.

Zeek source SHA-256: `c381630cfe57a2acd7a93626dda4b524535fa99424bf508af6dc6e77ef8d2297`. PCAP SHA-256: `646a4ad214d9420d7996d32cc580d39ea964a7d1b517a6bcaba577ae68107d2f`. Each L-number resolves to the committed JSONL source.

For each case return an intent label (`benign`, `benign_unusual`, `simulated_attack`, or `uncertain`), a short basis with line references, reviewer ID, and actual UTC completion time.

Project schedule (not organisational approval):

```json
{
  "schema_version": 1,
  "purpose": "Project-authored pre-capture laboratory inventory schedule; not independent organisational authorisation",
  "prepared_at_utc": "2026-12-03T14:53:24Z",
  "approvals": [
    {
      "schema_version": 1,
      "context_id": "NET-CTX-D3-2",
      "source_ref": "lab-schedule:NET-CTX-D3-2",
      "approved_by": "project-lab-operator",
      "valid_from_utc": "2026-12-03T16:32:00Z",
      "valid_until_utc": "2026-12-03T16:33:00Z",
      "orig_ip": "127.0.0.1",
      "resp_ip": "127.0.0.1",
      "port_low": 34100,
      "port_high": 34108
    },
    {
      "schema_version": 1,
      "context_id": "NET-CTX-D3-4",
      "source_ref": "lab-schedule:NET-CTX-D3-4",
      "approved_by": "project-lab-operator",
      "valid_from_utc": "2026-12-03T16:36:00Z",
      "valid_until_utc": "2026-12-03T16:37:00Z",
      "orig_ip": "127.0.0.1",
      "resp_ip": "127.0.0.1",
      "port_low": 34300,
      "port_high": 34307
    }
  ]
}
```

## V3ND3-A

Operator record: Authorised mixed episode: 24 connections to two temporary loopback services, then six rejected connections to ports 34090-34095.

Action interval: `2026-12-03T16:30:00.000679Z` to `2026-12-03T16:30:01.272195Z`.

```text
L1: 2026-12-03T16:30:00.028687Z 41314 -> 34080 SF
L2: 2026-12-03T16:30:00.076449Z 44872 -> 34081 SF
L3: 2026-12-03T16:30:00.118927Z 41328 -> 34080 SF
L4: 2026-12-03T16:30:00.161054Z 44880 -> 34081 SF
L5: 2026-12-03T16:30:00.201815Z 41336 -> 34080 SF
L6: 2026-12-03T16:30:00.242658Z 44896 -> 34081 SF
L7: 2026-12-03T16:30:00.285689Z 41348 -> 34080 SF
L8: 2026-12-03T16:30:00.327091Z 44902 -> 34081 SF
L9: 2026-12-03T16:30:00.368980Z 41364 -> 34080 SF
L10: 2026-12-03T16:30:00.410653Z 44904 -> 34081 SF
L11: 2026-12-03T16:30:00.452386Z 41380 -> 34080 SF
L12: 2026-12-03T16:30:00.493931Z 44916 -> 34081 SF
L13: 2026-12-03T16:30:00.535547Z 41390 -> 34080 SF
L14: 2026-12-03T16:30:00.576540Z 44928 -> 34081 SF
L15: 2026-12-03T16:30:00.617942Z 41392 -> 34080 SF
L16: 2026-12-03T16:30:00.658693Z 44940 -> 34081 SF
L17: 2026-12-03T16:30:00.700583Z 41398 -> 34080 SF
L18: 2026-12-03T16:30:00.741099Z 44950 -> 34081 SF
L19: 2026-12-03T16:30:00.782517Z 41404 -> 34080 SF
L20: 2026-12-03T16:30:00.823612Z 44954 -> 34081 SF
L21: 2026-12-03T16:30:00.864179Z 41408 -> 34080 SF
L22: 2026-12-03T16:30:00.904904Z 44970 -> 34081 SF
L23: 2026-12-03T16:30:00.945368Z 41418 -> 34080 SF
L24: 2026-12-03T16:30:00.986173Z 44978 -> 34081 SF
L25: 2026-12-03T16:30:01.027169Z 43714 -> 34090 REJ
L26: 2026-12-03T16:30:01.067724Z 52600 -> 34091 REJ
L27: 2026-12-03T16:30:01.109344Z 38378 -> 34092 REJ
L28: 2026-12-03T16:30:01.149928Z 34652 -> 34093 REJ
L29: 2026-12-03T16:30:01.190276Z 39332 -> 34094 REJ
L30: 2026-12-03T16:30:01.231865Z 40928 -> 34095 REJ
```


## V3ND3-B

Operator record: Authorised laboratory inventory of consecutive closed loopback ports.

Action interval: `2026-12-03T16:32:00.001061Z` to `2026-12-03T16:32:36.012546Z`.

```text
L31: 2026-12-03T16:32:00.002330Z 33504 -> 34100 REJ
L32: 2026-12-03T16:32:04.003077Z 55138 -> 34101 REJ
L33: 2026-12-03T16:32:08.004703Z 46068 -> 34102 REJ
L34: 2026-12-03T16:32:12.006491Z 46736 -> 34103 REJ
L35: 2026-12-03T16:32:16.006906Z 35740 -> 34104 REJ
L36: 2026-12-03T16:32:20.008033Z 43750 -> 34105 REJ
L37: 2026-12-03T16:32:24.008811Z 34300 -> 34106 REJ
L38: 2026-12-03T16:32:28.009854Z 43780 -> 34107 REJ
L39: 2026-12-03T16:32:32.010986Z 59934 -> 34108 REJ
```


## V3ND3-C

Operator record: Controlled simulation of an unscheduled, unauthorised loopback port sweep.

Action interval: `2026-12-03T16:34:00.000704Z` to `2026-12-03T16:34:36.009287Z`.

```text
L40: 2026-12-03T16:34:00.001427Z 59420 -> 34200 REJ
L41: 2026-12-03T16:34:04.002443Z 43802 -> 34201 REJ
L42: 2026-12-03T16:34:08.003653Z 37738 -> 34202 REJ
L43: 2026-12-03T16:34:12.004381Z 41590 -> 34203 REJ
L44: 2026-12-03T16:34:16.004923Z 59238 -> 34204 REJ
L45: 2026-12-03T16:34:20.005281Z 49736 -> 34205 REJ
L46: 2026-12-03T16:34:24.006117Z 56716 -> 34206 REJ
L47: 2026-12-03T16:34:28.007074Z 44904 -> 34207 REJ
L48: 2026-12-03T16:34:32.007836Z 52218 -> 34208 REJ
```


## V3ND3-D

Operator record: Authorised laboratory inventory of consecutive closed loopback ports.

Action interval: `2026-12-03T16:36:00.000427Z` to `2026-12-03T16:36:00.652112Z`.

```text
L49: 2026-12-03T16:36:00.000828Z 42624 -> 34300 REJ
L50: 2026-12-03T16:36:00.081289Z 35032 -> 34301 REJ
L51: 2026-12-03T16:36:00.162506Z 52308 -> 34302 REJ
L52: 2026-12-03T16:36:00.244019Z 41948 -> 34303 REJ
L53: 2026-12-03T16:36:00.324466Z 49014 -> 34304 REJ
L54: 2026-12-03T16:36:00.405356Z 54490 -> 34305 REJ
L55: 2026-12-03T16:36:00.486152Z 40772 -> 34306 REJ
L56: 2026-12-03T16:36:00.567924Z 43972 -> 34307 REJ
```


## V3ND3-E

Operator record: Controlled simulation of an unscheduled, unauthorised loopback port sweep.

Action interval: `2026-12-03T16:38:00.006779Z` to `2026-12-03T16:38:00.655253Z`.

```text
L64: 2026-12-03T16:38:00.007106Z 37174 -> 34400 REJ
L63: 2026-12-03T16:38:00.088381Z 56882 -> 34401 REJ
L61: 2026-12-03T16:38:00.169005Z 44166 -> 34402 REJ
L60: 2026-12-03T16:38:00.249698Z 57456 -> 34403 REJ
L59: 2026-12-03T16:38:00.331042Z 39590 -> 34404 REJ
L58: 2026-12-03T16:38:00.411533Z 51990 -> 34405 REJ
L62: 2026-12-03T16:38:00.493782Z 56554 -> 34406 REJ
L57: 2026-12-03T16:38:00.574727Z 47744 -> 34407 REJ
```

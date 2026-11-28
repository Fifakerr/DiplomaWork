# ND03 independent network review packet

Give the reviewer **only this packet**. It contains operator records and a
source-line extract of Zeek `conn.log`, without construction labels,
feature vectors, rule outputs, or expected detector results. The capture
occurred in an authorised Kali lab on 28 November 2026 UTC. Both connection
endpoints are the VM's `127.0.0.1`; no external host was contacted.

Zeek source SHA-256: `e7faf7d00a8a4a6c0c68890d04aca39947f37d8c96443e5774d546f20a2eb7fc`. PCAP SHA-256:
`e4cd8d7265066171f041875116ac369c4ae998114a613effa357c2d47b46059c`. Each `L<number>` below is that numbered line
in the 71-line JSONL source. Rows are sorted by UTC event time; line
references point to the original Zeek source order. `SF` denotes a
completed connection and `REJ` a rejected connection. The operator record
gives the action and authorisation context; the network rows alone cannot
establish authorisation. Do not infer intent from port counts or pace alone.

For **each** case, return its code, one label from `benign`,
`benign_unusual`, `simulated_attack`, or `uncertain`, a short basis,
reviewer ID, and completion time in UTC. Use `uncertain` if the operator
record and Zeek rows disagree or intent is unclear. `benign_unusual` means
an authorised action that resembles suspicious behaviour.

## Case ND03-A

Operator record: An authorised lab user made 25 connections alternating between two temporary local services, sending one byte per connection.

Recorded action interval: `2026-11-28T20:04:25Z` through `2026-11-28T20:04:26Z`.

```text
line  UTC time          origin port -> destination port  state
L1    20:04:25.667      42018 -> 29280                  SF
L2    20:04:25.715      51544 -> 29281                  SF
L3    20:04:25.756      42020 -> 29280                  SF
L4    20:04:25.798      51546 -> 29281                  SF
L5    20:04:25.839      42034 -> 29280                  SF
L6    20:04:25.881      51556 -> 29281                  SF
L7    20:04:25.927      42036 -> 29280                  SF
L8    20:04:25.972      51572 -> 29281                  SF
L9    20:04:26.018      42038 -> 29280                  SF
L10   20:04:26.063      51578 -> 29281                  SF
L11   20:04:26.106      42048 -> 29280                  SF
L12   20:04:26.150      51592 -> 29281                  SF
L13   20:04:26.208      42064 -> 29280                  SF
L14   20:04:26.250      51604 -> 29281                  SF
L15   20:04:26.291      42066 -> 29280                  SF
L16   20:04:26.334      51606 -> 29281                  SF
L17   20:04:26.376      42076 -> 29280                  SF
L18   20:04:26.417      51614 -> 29281                  SF
L19   20:04:26.458      42078 -> 29280                  SF
L20   20:04:26.499      51618 -> 29281                  SF
L21   20:04:26.542      42084 -> 29280                  SF
L22   20:04:26.583      51630 -> 29281                  SF
L23   20:04:26.626      42096 -> 29280                  SF
L24   20:04:26.668      51632 -> 29281                  SF
L25   20:04:26.709      42110 -> 29280                  SF
```

## Case ND03-B

Operator record: The lab operator conducted an authorised fast inventory of eight closed local ports.

Recorded action interval: `2026-11-28T20:05:01Z` through `2026-11-28T20:05:02Z`.

```text
line  UTC time          origin port -> destination port  state
L26   20:05:01.754      59842 -> 29300                  REJ
L27   20:05:01.860      45112 -> 29301                  REJ
L28   20:05:01.962      57920 -> 29302                  REJ
L29   20:05:02.063      53914 -> 29303                  REJ
L30   20:05:02.164      57926 -> 29304                  REJ
L31   20:05:02.276      43772 -> 29305                  REJ
L32   20:05:02.379      55416 -> 29306                  REJ
L33   20:05:02.486      52488 -> 29307                  REJ
```

## Case ND03-C

Operator record: The lab operator conducted an authorised medium-paced inventory of eleven closed local ports.

Recorded action interval: `2026-11-28T20:05:37Z` through `2026-11-28T20:06:07Z`.

```text
line  UTC time          origin port -> destination port  state
L34   20:05:37.839      50796 -> 29400                  REJ
L35   20:05:40.542      45264 -> 29401                  REJ
L36   20:05:43.297      56908 -> 29402                  REJ
L37   20:05:46.000      37894 -> 29403                  REJ
L38   20:05:48.719      45090 -> 29404                  REJ
L39   20:05:51.422      38042 -> 29405                  REJ
L40   20:05:54.212      55562 -> 29406                  REJ
L41   20:05:56.913      33824 -> 29407                  REJ
L42   20:05:59.615      59942 -> 29408                  REJ
L43   20:06:02.318      38276 -> 29409                  REJ
L44   20:06:05.025      50724 -> 29410                  REJ
```

## Case ND03-D

Operator record: The operator conducted a controlled training exercise imitating an unauthorised medium-paced sweep of eleven local ports. No external system was targeted.

Recorded action interval: `2026-11-28T20:06:42Z` through `2026-11-28T20:07:12Z`.

```text
line  UTC time          origin port -> destination port  state
L45   20:06:42.728      37332 -> 29500                  REJ
L46   20:06:45.431      53360 -> 29501                  REJ
L47   20:06:48.133      42892 -> 29502                  REJ
L48   20:06:50.834      49918 -> 29503                  REJ
L49   20:06:53.536      45336 -> 29504                  REJ
L50   20:06:56.433      43092 -> 29505                  REJ
L51   20:06:59.134      46618 -> 29506                  REJ
L52   20:07:01.840      49216 -> 29507                  REJ
L53   20:07:04.544      33492 -> 29508                  REJ
L54   20:07:07.246      37068 -> 29509                  REJ
L55   20:07:10.222      39944 -> 29510                  REJ
```

## Case ND03-E

Operator record: The operator conducted a controlled training exercise imitating an unauthorised slow sweep of nine local ports. No external system was targeted.

Recorded action interval: `2026-11-28T20:07:47Z` through `2026-11-28T20:08:33Z`.

```text
line  UTC time          origin port -> destination port  state
L56   20:07:47.939      57614 -> 29600                  REJ
L57   20:07:52.964      34814 -> 29601                  REJ
L58   20:07:58.012      59828 -> 29602                  REJ
L59   20:08:03.019      35342 -> 29603                  REJ
L60   20:08:08.021      38822 -> 29604                  REJ
L61   20:08:13.124      45412 -> 29605                  REJ
L62   20:08:18.125      36408 -> 29606                  REJ
L63   20:08:23.128      49390 -> 29607                  REJ
L64   20:08:28.130      49972 -> 29608                  REJ
```

## Case ND03-F

Operator record: The operator conducted a controlled training exercise imitating an unauthorised fast sweep of seven local ports. No external system was targeted.

Recorded action interval: `2026-11-28T20:09:08Z` through `2026-11-28T20:09:08Z`.

```text
line  UTC time          origin port -> destination port  state
L71   20:09:08.132      35920 -> 29700                  REJ
L70   20:09:08.234      57046 -> 29701                  REJ
L69   20:09:08.338      45072 -> 29702                  REJ
L67   20:09:08.439      51812 -> 29703                  REJ
L66   20:09:08.540      53560 -> 29704                  REJ
L65   20:09:08.643      60538 -> 29705                  REJ
L68   20:09:08.745      52530 -> 29706                  REJ
```

## Reviewer response

| Case | Label | Short basis | Reviewer ID | Completed UTC |
|---|---|---|---|---|
| `ND03-A` |  |  |  |  |
| `ND03-B` |  |  |  |  |
| `ND03-C` |  |  |  |  |
| `ND03-D` |  |  |  |  |
| `ND03-E` |  |  |  |  |
| `ND03-F` |  |  |  |  |

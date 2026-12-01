# Prospective v2 laboratory challenge result

## Protocol and provenance

The v2 code, plans, laboratory schedule, and 29 file hashes were frozen in
`plans/v2_challenge_freeze_2026-12-01.json` before either new capture. SSH
and network source packets were audited and committed before the reviewer
response. The ten-case response was committed as `a345834`; the frozen
`evaluate_v2_challenge_once.py` command was then run once at
`2026-12-01T17:39:25Z`. It verified the frozen hashes and wrote a label-free
`demo/v2_challenge_2026-12-01/findings.json` before joining the reviewer and
construction labels in `comparison.json`. Both outputs are retained without
rerunning or tuning on these cases.

The user attests that the colleague saw only the source packet. Reviewer
identity and packet isolation are not independently verifiable. The supplied
wording closely parallels the assistant's earlier example. The reviewer did
not provide an exact completion time; `2026-12-01T17:37:44Z` is the first UTC
time checked after receipt and is explicitly a receipt-time proxy in the
review fixture, not a measured review-completion time. All ten returned
labels agree with the separately stored construction labels. No case was
excluded from this descriptive comparison.

## SSH: five cases

| Case | Reviewed label | v1 rule / ML / OR | v2 rule / ML / OR | Source basis |
|---|---|---|---|---|
| S2-A | benign | no finding | no finding | Accepted password at L1; no failure |
| S2-B | benign | no finding | no finding | Failure L2, success L4 |
| S2-C | benign_unusual | finding | finding | Failures L2, L6, L10; success L12 |
| S2-D | simulated_attack | finding | finding | Failures L2, L6, L9; success L11 |
| S2-E | simulated_attack | no finding | no finding | Failures L2, L6; success L8 |

For **each** of the six SSH decisions (v1 rule, ML, OR; v2 rule, ML, OR),
the case counts are **TP 1, FP 1, TN 2, FN 1**. S2-C is a false alert because
the three failures were authorised; S2-E is missed because two failures do
not reach the frozen threshold of three in five minutes. The SSH rule
evidence for S2-C and S2-D points to the listed failure and success lines.
The v2 source-order policy correctly counts S2-B's same-second failure as
one preceding event, whereas v1 features count zero. This does not alter a
decision at the three-failure threshold. Both SSH ML variants use the same
frozen model ID, `ssh-logreg-v0-c3b754d454d7`; their evaluated feature
vectors can differ.

## Network: five cases

| Case | Reviewed label | Raw rule | ML | Context policy |
|---|---|---|---|---|
| N2-A | benign | no match | no match | no finding |
| N2-B | benign_unusual | match | no match | expected authorised activity, `CTX-V2-FAST` |
| N2-C | benign_unusual | match | no match | expected authorised activity, `CTX-V2-SLOW` |
| N2-D | simulated_attack | match | no match | needs review; context unavailable |
| N2-E | simulated_attack | match | no match | needs review; context unavailable |

The raw network rule has **TP 2, FP 2, TN 1, FN 0**. Network ML has
**TP 0, FP 0, TN 3, FN 2**. Treating `needs_review` as a positive triage
decision, the context policy has **TP 2, FP 0, TN 3, FN 0** on these five
cases. The policy does not assert that N2-D or N2-E is an attack. It keeps
them for review because no matching schedule record exists. For N2-B and
N2-C, it attaches the pre-capture schedule references to the first eight
rule-evidence lines and records their activity as expected. The schedule
was authored by the project laboratory; it is not independent organisational
approval.

## Interpretation and limits

This is a ten-case, controlled loopback challenge and a **descriptive lab
result**, not an estimate of operational SOC accuracy. The SSH and network
operator records provide intent that packets and authentication logs alone
cannot prove. The project-authored network schedule supplies authorisation
context for N2-B and N2-C. The SSH capture also had a service SSH connection
between declared cases; it is absent from the bounded per-case journals, so
these are selected episodes rather than a pristine continuous timeline.

The frozen v2 SSH policy did not improve case-level decisions in this
challenge. The network context policy reduced review workload on the two
scheduled inventory episodes, conditional on the schedule being trustworthy
and available. A future SSH threshold or ML change must be developed on new
development data, without using these held-out cases for tuning.

## Reproducibility

- Frozen manifest SHA-256:
  `e2c01e2f5bc1b91fb68776c90a580ee679c86ca85c2166f03c2ea6eb5eaa4cc9`.
- Reviewer fixture SHA-256:
  `1f8a06d8fa47dbf04776ffdf8d561805ec8c546913a6bd2df73d95de41e87c8f`.
- Label-free findings SHA-256:
  `781a7576d2c3bea0bd59666d28022ccbb3ee5ef59aa49d9a1a6195fc10987755`.
- Comparison SHA-256:
  `d1ce6819fa1102679c8e41d914c2a91811aa62e01792504783a9ec5065d6020a`.
- The automated suite had 86 passing tests before the one-time run. The
  source audits and capture receipts are documented in
  `docs/V2_CHALLENGE_SSH_SOURCE_2026-12-01.md` and
  `docs/V2_CHALLENGE_NETWORK_SOURCE_2026-12-01.md`.

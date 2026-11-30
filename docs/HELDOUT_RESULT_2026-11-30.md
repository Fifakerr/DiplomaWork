# One-time held-out laboratory challenge result

The 20-case challenge was predeclared and captured as described in
`HELDOUT_FOUR_GROUP_PLAN_2026-11-30.md`. The user-forwarded second review and
the one-time evaluator were committed together as `828dc70` before scoring.
At `2026-11-30T15:14:57Z`, the evaluator made its first and only run on these
four groups. It checked all 12 frozen detector-code hashes and source hashes,
fit the existing candidate models only on their original development rows,
and scored the held-out source before joining any labels. No rule threshold,
ML threshold, feature, or fusion policy was changed.

The score files are
`demo/heldout_2026-11-30/findings.json` (label-free detector output) and
`demo/heldout_2026-11-30/comparison.json` (separate labels and comparison).
The case unit is one bounded SSH journal or Zeek connection episode. The
review labels put `simulated_attack` in the positive class; `benign` and
`benign_unusual` are negative. All 20 cases have a review and agree with the
predeclared construction labels. There were no uncertain or excluded cases.

## Counts on these selected cases

| Modality | Detector | TP | FP | TN | FN | Rule/ML disagreements |
|---|---|---:|---:|---:|---:|---:|
| SSH, 10 cases (4 simulated attacks) | Python rule | 2 | 2 | 4 | 2 | 0 |
| SSH | Logistic candidate | 2 | 2 | 4 | 2 | 0 |
| SSH | OR fusion | 2 | 2 | 4 | 2 | 0 |
| Network, 10 cases (4 simulated attacks) | Python port-sweep rule | 2 | 2 | 4 | 2 | 4 |
| Network | Logistic candidate | 0 | 0 | 6 | 4 | 4 |

The SSH rule uses at least three failed passwords followed by success for
the same user and host within five minutes. Its false positives are H01-C
and H02-C: authorised users made three and four mistakes. Its false negatives
are H01-D and H02-D. H01-D has only two failures. H02-D has three recorded
failures, but its last `Failed password` and `Accepted password` lines both
carry `09:18:14` in the second-resolution syslog. The frozen rule and SSH
feature extractor require a failure time strictly earlier than the success
time, so they count only two failures. H02-A's one failure also shares a
second with success, making its extracted failure count zero; its negative
decision is unaffected. The SSH ML candidate and OR fusion make exactly the
same decisions as the rule in all ten cases. The ML score is uncalibrated.

The network rule requires eight distinct destination ports for the same
endpoint pair within 30 seconds. Its false positives are NH01-C and NH02-B,
both authorised inventories. Its false negatives are NH01-D and NH02-D,
both simulated sweeps across only six or seven ports. NH01-E and NH02-E are
rule true positives despite the latter's 36-second overall span: eight
connections fit inside the 30-second sliding window. The network ML score
stays below its frozen 0.5 threshold on every case (maximum 0.4860), including
all four simulated attacks. Four network cases are rule-only matches. No
network fusion policy exists in this version.

All 20 source hashes and 203 detector evidence references in the two JSON
outputs resolve to committed source lines. For example, the H02-D source
is `tests/fixtures/H02-D.log` (last failure line 11, success line 13),
NH01-E's rule evidence resolves to lines 48–41 of
`tests/fixtures/network_holdout_2026-11-30_run01_zeek_conn.jsonl` in
timestamp order, and NH02-E's rule evidence resolves to lines 47–54 of
`tests/fixtures/network_holdout_2026-11-30_run02_zeek_conn.jsonl`.

## Interpretation and next gate

The reviewer labels were forwarded by the user. The user confirmed that the
colleague saw only the packet, without the assistant's example, construction
labels, or detector outputs. However, the first 18 review bases are identical
word for word to the assistant's example shown to the user before the
forwarded response. This overlap has no verified explanation. Reviewer
identity and packet access were not independently verified. The review is
therefore suitable for a transparently qualified selected-case comparison,
not a strong independently established ground-truth claim.

These purpose-built cases are repeated localhost activity on one Kali VM.
They show failure modes of the frozen candidates; they do not estimate
operational detection accuracy, precision, or recall. The SSH and network
counts must remain separate. After this opening, these 20 cases are no
longer untouched test data. Investigate second-resolution SSH ordering and
authorisation/context features on development and validation data, then
predeclare and collect new held-out groups before assessing any revised
candidate. Preserve this result unchanged as the first frozen comparison.

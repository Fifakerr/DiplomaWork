# First offline network ML candidate: frozen result

The experiment was [predeclared](NETWORK_FIRST_ML_PLAN_2026-11-30.md) in
commit `b431643`. The implementation and training-only checks were committed
as `36e98aa` before the first network ML score on ND03. The frozen Python
network rule and six-feature extractor were not changed. This result records
the first scored candidate, not a tuned replacement for the rule.

## Inputs and frozen method

The unit is one bounded Zeek TCP connection episode. The logistic candidate
fits exactly eight development episodes: ND01-A–C and ND02-A–E. ND01 has
three construction labels only; ND02 has five user-forwarded second reviews
agreeing with the construction labels. The target is 1 for
`simulated_attack`, 0 for `benign` and `benign_unusual`. ND03-A–F are six
internal validation episodes. Neither their rows nor labels fit the model,
feature means, feature scales, or decision threshold. ND03's source, features,
rule outputs, and labels had already been inspected before this experiment,
so ND03 is not a blind held-out test.

The candidate uses the six frozen `network-episode-v1` numeric features,
standardised on development only. It uses 1,200 full-batch logistic steps,
learning rate 0.1, L2 coefficient 1.0 on weights, and match threshold 0.5.
Its uncalibrated score is not an attack probability. The reproducible model
ID is `network-logreg-v0-1c383ff46070`; its exact training IDs, source
hashes, label-provenance counts, target digest, and fitted parameters are in
[`model.json`](../demo/network_first_candidate/model.json).

## Observed comparison

| Group | Episodes | Rule matches | ML matches | Rule/ML disagreements |
|---|---:|---:|---:|---:|
| ND01, development engineering only | 3 | 2 | 0 | 2 |
| ND02, development engineering only | 5 | 2 | 0 | 2 |
| ND03, internal validation | 6 | 3 | 0 | 3 |
| **Total selected cases** | **14** | **7** | **0** | **7** |

All disagreements are rule-only matches. At the frozen threshold, the
candidate produces no additional network detection. It also fails to mark
the simulated attack episodes that the rule marks. The rule's ND03 matches
are ND03-B and ND03-C (authorised inventories labelled `benign_unusual`)
and ND03-D (`simulated_attack`). ND03-E and ND03-F are labelled simulated
attacks and remain unmarked by both detectors. This illustrates that the
same port-sweep telemetry can appear in authorised and attack simulations;
network rows do not establish operator authorisation.

The separate [evaluation JSON](../demo/network_first_candidate/evaluation.json)
contains all selected case labels, statuses, and scores. The
[analyst findings JSON](../demo/network_first_candidate/findings.json) and
[HTML view](../demo/network_first_candidate/report.html) contain no scenario
labels. They show both detector versions, disagreements, source hashes, and
resolvable Zeek source-line evidence. The model does not replace or suppress
the rule; no network fusion policy is implemented in this experiment.

## Reproduction and limits

From the repository root, one command regenerates all four artifacts:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B network_first_candidate.py --output-dir demo/network_first_candidate
```

The regression test compares the replay with committed artifacts and all
three frozen rule outputs, checks training provenance, and resolves event
references to Zeek JSONL lines. These are 14 deliberately selected, repeated
loopback cases from one VM, with only eight training rows. ND01 training
labels lack independent second review. The user's account of later second
reviews is recorded, but reviewer identity and packet access were not
independently verified by the project. No held-out network group or live SOC
traffic was evaluated. No precision, recall, F1, or operational accuracy
estimate is justified. Parameters were not changed after seeing ND03 scores.

The next network step is to preserve this candidate as a baseline, collect
more varied authorised and simulated episodes in separate groups, and reserve
an untouched held-out group before considering another model or a network
fusion policy. SSH and network outputs can later be shown in one application
without treating their labels or scores as interchangeable.

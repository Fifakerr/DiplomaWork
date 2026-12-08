# v3 candidate fit and development replay — 8 December 2026

**Status:** the registered candidates have been applied to the complete
development groups. Every score below is in-sample: the network model was
fit on these ten network episodes, and SSH counts are development diagnostics.
This is not a held-out comparison and does not establish operational SOC
accuracy.

Reproduce the development fit and replay with:

```powershell
python build_v3_development_candidate.py
```

The command writes the [network model](../demo/v3_development_candidate/network_model.json),
[network case outputs](../demo/v3_development_candidate/network_scores.json),
[SSH case outputs](../demo/v3_development_candidate/ssh_scores.json), and
[provenance](../demo/v3_development_candidate/provenance.json). It does not
read or start any service. Event references in the outputs resolve to the
committed sources.

## Network behavior candidate

The model ID is `network-v3-behavior-bb63569461f6`. It uses the registered
six numeric `network-episode-v1` fields, development-only standardisation,
1,200 full-batch logistic steps, learning rate 0.1, L2 coefficient 1.0,
and fixed 0.5 candidate-score threshold. Its target is a rejected-only
consecutive port sweep. The eight scheduled and simulated sweep episodes
share the same behavior target; reviewer intent is not the training target.

| Development outcome | In-sample result |
| --- | ---: |
| Registered sweep positives matched | 8 / 8 |
| Service and mixed negative controls matched by ML | 0 / 2 |
| Existing eight-port rule matches | 5 / 10 |
| Context results `expected_authorized_activity` | 4 |
| Context results `needs_review` | 5 |

The old rule matches the four sweeps in run03 and also matches the mixed
negative `V3ND3-A` because that case has eight distinct destination ports.
The v3 ML candidate scores that mixed case 0.197847, below its fixed cutoff;
the overall network finding remains `needs_review` because the existing
rule still matched and the lab schedule does not cover that mixed action.
The model's candidate scores are uncalibrated and are not attack probabilities.

## SSH behavior and context

The v3 rule looks for at least two password failures for the same user and
host during the preceding five minutes, followed by a successful login. The
existing ML model remains frozen at `ssh-logreg-v0-c3b754d454d7`; its outputs
are shown next to the new rule. The context layer uses only the pre-capture
project lab records and retains the underlying rule/ML findings.

| Development outcome | Existing three-failure rule | v3 two-failure rule |
| --- | ---: | ---: |
| Total matched episodes | 4 / 10 | 8 / 10 |
| Reviewer-labelled simulated attacks matched | 2 / 4 | 4 / 4 |
| Matched authorised exercises routed to `expected_authorized_activity` | — | 4 / 4 |
| Matched simulations routed to `needs_review` | — | 4 / 4 |

The new rule adds four two-failure episodes: two authorised exercises and two
simulations. The context policy distinguishes their predeclared lab records
for triage while leaving the telemetry finding visible. The four matching
records are project-authored lab schedules, not proof of external
organisational authorisation.

## Review reconciliation and next gate

The 20 independent reviewer labels are joined into the case outputs after
model fitting and scoring. They were not included in numeric features or
network training targets. Nineteen agree with predeclared construction
intent; `V3ND3-A` remains `benign_unusual` by reviewer and `benign` by
construction. Both labels remain visible in the artifacts.

The fixed development candidates were frozen on 8 December 2026 in the
[candidate freeze manifest](../plans/v3_candidate_freeze_2026-12-08.json),
against code commit `93d0118b0cd645f2b1ab08a20dffbc1fb7e973c8`. No validation
groups have been assigned yet. The next performance gate is two new
prospective validation groups per modality. Each candidate will be run once
on those untouched groups; no development threshold or architecture tuning
is allowed on validation. The partial December captures and previously
opened November/December challenges remain excluded from that validation.

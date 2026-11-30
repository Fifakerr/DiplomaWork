# Predeclared first network ML candidate

Prepared on 30 November 2026 before fitting a network model or scoring ND03
with it. Baseline repository commit: `df8b1f8`. This is an offline technical
candidate, not a deployment or an operational accuracy study. The frozen
network rule and six-feature extractor remain unchanged. ND03's source,
features, rule outputs, and scenario labels have already been inspected in
prior project work; ND03 is an **internal validation challenge group**, not a
blind held-out test. No algorithm, threshold, or feature may be selected from
the network candidate's ND03 output.

## Unit, splits, and targets

- Unit: one complete bounded Zeek episode. Keep complete capture groups
  together; do not split source rows between training and validation.
- Fit on exactly eight `development_engineering_only` episodes from ND01
  (three) and ND02 (five). ND01 has predeclared construction labels without a
  second review. ND02 has five user-forwarded second reviews agreeing with
  construction labels. Record that provenance in the model artifact.
- Score ND03's six `validation` episodes only after model code, parameters,
  and training-only checks are committed. ND03 has second reviews agreeing
  with construction labels. Never use ND03 to fit scaling, weights, or a
  threshold. There is no network held-out group.
- Binary target: `simulated_attack` is 1; `benign` and `benign_unusual` are 0.
  Reject uncertain, missing, or conflicting labels. The target records the
  controlled scenario's intent, which network rows alone cannot establish.

## Features and fixed model

The model receives only the six numeric fields in the frozen
`network-episode-v1` `features` object, in its declared order:
`connection_count`, `distinct_destination_port_count`,
`destination_port_diversity_ratio`, `rej_fraction`, `event_span_seconds`, and
`median_interarrival_seconds`. Group IDs, case IDs, absolute ports, endpoint
addresses, source references, calendar times, operator notes, rule outputs,
and labels are not model features. Training labels are used only as targets.

Use deterministic full-batch logistic regression with intercept and zero
initial weights. Standardise each feature with development-only means and
population standard deviations; substitute scale 1 for zero variance. Run
1,200 gradient steps at learning rate 0.1 with L2 coefficient 1.0 on weights
only. The fixed match threshold is 0.5. These settings match the first SSH
candidate's simple baseline and are fixed before the network ML replay.
Use Python standard library only. Scores are uncalibrated candidate scores,
not probabilities of attack. Include feature-set version, model ID, exact
training IDs and source hashes, label-provenance counts, and a digest of
training targets in the model artifact.

## Rule comparison and outputs

Independently replay the frozen Python network rule and score the model on
each of the 14 episodes. Emit model JSON, a label-free analyst JSON with
both detector outputs and resolvable source-line evidence, a separate
descriptive evaluation JSON containing scenario labels, and a self-contained
HTML view without labels. Use the existing network detector-result contract
for both outputs. Record match/no-match disagreements; do not silently treat
an unavailable result as a no-match. No fusion policy, live service, Wazuh,
database, or automatic response is introduced at this stage.

## Acceptance checks

1. Fit uses exactly ND01-A..C and ND02-A..E; no ND03 source or label is read
   by the training function. All feature scaling comes from those eight rows.
2. The fitted model is deterministic under input-order changes. Invalid or
   mismatched feature schemas, nonfinite values, duplicate observations, and
   missing or disputed labels fail explicitly.
3. The rule output for every group remains identical to its committed replay;
   ML and rule detector records have valid versions, status, score, and
   source-line evidence references.
4. Analyst JSON and HTML contain no construction or second-review labels.
   Only the separate evaluation artifact reads labels, after scoring.
5. A single documented command reproduces all artifacts. Report selected
   case outcomes and disagreements without precision, recall, F1, or an
   operational accuracy claim. State the tiny, repetitive, single-VM sample
   and absence of held-out data.

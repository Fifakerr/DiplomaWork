# v3 candidate registry before new development capture

**Status:** prospective engineering choices, not fitted models, detector
outputs, or evaluation results. Registered on 3 December 2026 before the
four new development groups act. The old 20-case held-out set and ten-case
v2 challenge informed the error analysis, so they are opened examples and
cannot select, fit, or validate any candidate below.

## Units and labels

The unit is one complete, bounded SSH login episode or network Zeek episode.
Groups stay intact: the two 3 December groups per modality are development;
the later validation groups will be named and captured separately. Case IDs,
port numbers, plan labels, operator notes, schedule IDs, and timestamps are
excluded from numeric detector inputs.

For SSH, behavior truth is whether at least two failed password connections
to the same user and host precede one successful password connection within
five minutes. This is a **telemetry pattern**, regardless of authorisation.
The independent reviewer supplies the separate intent label. One-error and
zero-error logins are behavior negatives. Same-second ties use verified
source-line order. Wrong user, wrong host, and out-of-window controls are
synthetic functional tests; the current single-account VM capture does not
pretend to provide independent real-world identities.

For network, the binary behavior target is a **rejected-only consecutive
port sweep**. The planned six-, seven-, eight-, and nine-port rejected
episodes are positives whether scheduled or simulated. Heavy connections to
two services and the mixed episode with 24 completed connections plus six
rejections are negatives for this narrowly defined target. The mixed case
is also reported by its three-class `mixed_traffic` construction label so
the binary simplification remains visible. Review intent (`benign`,
`benign_unusual`, `simulated_attack`, or `uncertain`) is independent of this
behavior target and never inferred from a Zeek row.

## Fixed candidates

| Modality | Baseline | v3 candidate | Selection boundary |
| --- | --- | --- | --- |
| SSH behavior | Frozen rule: three failures, same user/host, five minutes. | Two failures, same user/host, five minutes, requiring success after failures by timestamp and verified source-line order. Retain the old rule and ML outputs alongside it. | No threshold search. The two-failure value is fixed here before new capture. |
| SSH context | No SSH schedule overlay in the frozen result. | `ssh_context_policy.py` v0 with exact prior record, full episode coverage, failure bound, user, host, and origin match; missing or ambiguous records remain in review. | No context scope expansion based on validation. A record does not erase a detector match. |
| Network behavior | Frozen eight-distinct-port/30-second rule; frozen v1 intent-target ML is descriptive only and not a behavior baseline. | Full-batch logistic regression using exactly the six fields of `network-episode-v1`, development-only standardisation, 1,200 steps, learning rate 0.1, L2 coefficient 1.0, fixed 0.5 score cutoff. Train on the new behavior target, emit a new model and feature-set version. | One architecture and one cutoff. No tuning from validation. Score is uncalibrated, not attack probability. |
| Network context | Existing `network_context_policy.py` v0. | Apply only exact pre-capture project schedule records to triage. Report underlying rule and ML behavior separately. | A schedule is a laboratory record, not independent organisational authorisation. |

The v3 SSH behavior rule and v3 network model have **not** been implemented
or fitted at registration. If a complete development episode or a reviewer
label is missing, report the exclusion and its reason; do not manufacture a
negative. Training provenance must list source hashes, group IDs, target
digest, feature version, model ID, and the distinction between construction
and independent review labels.

## One-time validation decision

After the new development sources and reviews are committed, freeze code,
model, candidate-set manifest, and source hashes. Then collect two later
validation groups per modality under separate prospective plans. Run each
candidate once on those groups. Report case-level TP/FP/TN/FN for observable
behavior and the separate number sent to analyst review, with source-line
references. Also report intent errors, but never call telemetry-only
behavior classification an authorisation verdict.

The v3 network model is eligible for promotion only if it detects more
rejected-only sweeps than the frozen rule on untouched validation without
adding a match on either heavy-service or mixed negative control. The SSH
two-failure candidate is eligible only if it finds more matched attack
episodes than the three-failure rule while the exact context policy routes
all matched authorised exercises to `expected_authorized_activity` and
keeps missing/mismatched context in review. Any incomplete evidence or
failed criterion retains the frozen baseline and reports the null result.
These are small laboratory counts, not operational SOC accuracy estimates.

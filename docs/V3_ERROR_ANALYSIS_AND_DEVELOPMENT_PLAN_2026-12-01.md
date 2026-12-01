# v3 error analysis and development plan

**Status:** plan, not a v3 implementation or a new evaluation. The v1 and v2
code, source snapshots, reviewer responses, and one-time results stay frozen.
This document uses opened cases to formulate hypotheses. It does not fit a
model, choose a threshold, or rescore an old held-out group.

## Evidence behind the next change

The first [20-case held-out comparison](HELDOUT_RESULT_2026-11-30.md) and the
new [ten-case v2 challenge](V2_CHALLENGE_RESULT_2026-12-01.md) are separate
descriptive laboratory results, not pooled accuracy estimates.

| Opened challenge | Finding from the frozen comparison | Failure to address |
|---|---|---|
| First SSH, 10 cases | Rule, ML, and OR: TP 2, FP 2, TN 4, FN 2 | Authorised three/four-error episodes triggered; two-error and same-second episodes could be missed. |
| New SSH, 5 cases | Every v1/v2 variant: TP 1, FP 1, TN 2, FN 1 | S2-C (authorised three errors) triggered; S2-E (two-error simulation) did not. |
| First network, 10 cases | Rule: TP 2, FP 2, TN 4, FN 2; ML: TP 0, FP 0, TN 6, FN 4 | The rule also marked authorised inventories and missed six/seven-port sweeps; ML marked none. |
| New network, 5 cases | Rule: TP 2, FP 2, TN 1, FN 0; ML: TP 0, FP 0, TN 3, FN 2 | The rule marked both scheduled and unscheduled sweeps; ML again marked none. Context sent only unscheduled matches to review. |

The SSH rule has a fixed **three failures, same user and host, five-minute**
condition. S2-C and S2-D both meet it; their differing intent is supplied by
operator records, not by the four numeric SSH features. Lowering the threshold
could surface S2-E, but would also surface more legitimate mistakes and would
not resolve the C/D ambiguity. The v2 source-order correction changes S2-B's
preceding-failure feature from zero to one, without changing its decision.
The previous H02-D same-second weakness motivated that correction, but H02-D
was not rescored as a new held-out result.

The network model was fitted on **eight** development episodes from two
groups, including three with construction-only labels, with a frozen 0.5
candidate-score threshold. It uses six traffic features: connection count,
distinct ports, port diversity, rejected fraction, event span, and median
interarrival time. On the new challenge, matched scheduled/unscheduled pairs
have the following nearly indistinguishable telemetry:

| Pair | Shared structure | ML scores | Context difference |
|---|---|---|---|
| N2-B / N2-D | Nine rejected connections to nine ports, about one second | 0.441193 / 0.440910 | B has a pre-capture lab schedule record; D does not. |
| N2-C / N2-E | Ten rejected connections to ten ports, about 36 seconds | 0.486091 / 0.486120 | C has a pre-capture lab schedule record; E does not. |

The small timing differences are capture variation, not evidence of
authorisation. These six features contain no reliable authorisation signal.
Changing the ML cutoff to classify the
unscheduled member of either pair differently from its scheduled counterpart
would select on this opened test and would rely on incidental timing jitter.
The network rule's **eight distinct ports in 30 seconds** describes scan-like
behavior; the project-authored schedule changes review priority, not what
the packets show. `needs_review` is not an attack verdict.

## v3 hypotheses and output contract

1. **Separate behavior from authorisation.** Rule and ML outputs should
   describe observable SSH or network patterns. A versioned context policy
   should add `expected_authorized_activity`, `needs_review`, or
   `context_unavailable` without overwriting the underlying rule/ML result.
   Neither a password log nor Zeek `conn.log` establishes an operator's right
   to act.
2. **SSH context is narrow and auditable.** A candidate record must exist
   before the activity and identify source reference, issuer, UTC validity,
   user, host, origin, and the specific exercise or change scope. A generic
   approval to use an account is insufficient to suppress a failure burst.
   Full scope must match; expiry, wrong principal/host/origin, partial
   coverage, ambiguity, or missing context must preserve the review queue.
   The existing detector evidence and priority remain visible to the analyst.
3. **Network ML targets behavior.** A future candidate may score a defined
   sweep pattern, including scheduled and unscheduled sweeps as the same
   behavioral class. Authorisation is supplied to the context policy, not
   inferred from the six traffic features or a case ID. This is a different
   target from the current `simulated_attack` classifier; its results must be
   reported separately, with a new model/feature-set version. The old model
   remains the frozen baseline.
4. **Unknown context is explicit.** No record, unavailable lookup, or a
   mismatching record is shown as such. A behavior match with unknown context
   enters review; it is not silently labelled benign or malicious.

No v3 threshold or model architecture is selected in this document. The
candidate set, feature definitions, and allowed threshold choices will be
written down **before** the new validation groups are opened.

## New data and provenance protocol

The 20 November held-out cases and ten December v2 cases are opened tests:
none may fit v3 parameters, set a cutoff, or select a policy. The original
29 development/validation cases may be inspected as historical engineering
data, but their already-seen validation rows cannot provide a new blind
validation result.

Target the following **new, non-overlapping groups** as an engineering
minimum, with five complete episodes per group. Group IDs, exact actions,
schedule records, split membership, and capture-code hashes must be committed
before the corresponding capture. Source hashes are recorded after capture
and committed before any detector replay. Capture dates and exact IDs will
be set when the lab is ready; they are not invented retrospectively here.

| Modality | Development | Validation held back from fitting | Required contrasts |
|---|---:|---:|---|
| SSH | Two groups, 10 episodes | Two later groups, 10 episodes | Authorised and simulated matched sequences with two/three/four errors; ordinary zero/one-error logins; same-second ordering; wrong user/host and out-of-window controls. |
| Network | Two groups, 10 episodes | Two later groups, 10 episodes | Matched scheduled/unscheduled fast, medium, and slow sweeps; six/seven/eight-plus ports; many ordinary connections to few services; mixed accepted/rejected traffic. |

These small counts support functional and descriptive checks only. A later
final test needs separate groups after v3 is frozen, preferably on another
day and host or a materially different source. Repeating localhost actions
on the same VM cannot establish operational SOC accuracy. The inspected
public SSH logs lack the required intent labels or matching auth events;
the [external-data audit](SSH_EXTERNAL_DATA_AUDIT_2026-11-22.md) treats them
as format checks, not automatic ground truth for this task.

For every group, retain raw evidence outside Git; commit pseudonymised
sources, a label-free manifest, construction labels in a separate file, and
a reviewer-only packet. Require source-line citations, reviewer ID, and the
reviewer's **actual UTC completion time**. Never substitute message receipt
time without marking it as a proxy. Send the reviewer only source and
operator records, without assistant example labels or detector outputs.
If review independence cannot be demonstrated, say so in the result.

The laboratory schedule must be authored and committed before capture,
independently of detector scores, and bound to narrow actions. Project
laboratory scheduling is not an organisational change approval. Real SOC
use would need a verified external approval source and stronger actor
identity. A late or broad record cannot justify a retrospective downgrade.

## Gates before promotion

| Gate | Checkable criterion |
|---|---|
| Source integrity | Every declared episode is complete; raw and sanitised SHA-256 match receipts; all detector references resolve to exact source lines; no unassigned network rows or unreported capture loss. Deviations remain recorded. |
| Split integrity | New development and validation groups are disjoint by capture group and time. Opened November/December challenge IDs never enter fitting, scaling, cutoff selection, or candidate selection. |
| SSH behavior | Synthetic controls verify same-second source order, three failures in five minutes, one-error negative, user/host separation, and out-of-window exclusion. The rule and ML evidence remain visible under every context status. |
| Context policy | Exact pre-existing, in-scope records are traceable; expired, partial, wrong-identity, ambiguous, and missing records never mark a matched event as expected activity. The policy never rewrites a rule or ML decision. |
| Network behavior | The new target has explicit observable labels. On untouched validation groups, report case-level TP/FP/TN/FN for sweep behavior and review volume separately from authorisation. Compare against the eight-port/30-second rule and frozen ML baseline; do not merge targets into one accuracy number. |
| Candidate choice | Declare a finite candidate/threshold set before validation. Promote a new behavioral model only if it improves the prespecified validation comparison without new matches on heavy-service controls; otherwise retain the baseline and report the null result. Freeze code, features, model, threshold, context schema, and hashes before any later final test. |
| Demo contract | The analyst view shows both raw detector outputs, context provenance or lack of it, priority, versions, and source-line links. Reviewer labels and construction labels stay outside the runtime view. |

With ten validation episodes per modality, a percentage metric would be
unstable. Report the actual case counts and uncertainty; do not call this
an operational accuracy estimate. Latency, live Wazuh/Zeek integration,
review storage, and clean-install rehearsal remain separate roadmap gates.

## Next implementation artifacts

1. Commit exact new development/validation action plans and narrow context
   record schema before capture; keep all opened test groups excluded.
2. Add a standalone SSH context-policy candidate and its mismatch/expiry
   tests, preserving the frozen SSH v1/v2 decisions.
3. Define network sweep-behavior labels and a finite v3 feature/model
   candidate set using development groups only. Record provenance and
   group-level splits in model metadata.
4. Capture and audit the new development groups; fit there. Capture later
   validation groups and perform one declared comparison. Freeze the chosen
   candidate or the unchanged baseline for a genuinely new final test.

# Post-test engineering candidate plan

This plan follows the one-time result in `HELDOUT_RESULT_2026-11-30.md`.
The 20 opened H01/H02/NH01/NH02 cases are excluded from fitting, tuning,
validation, and candidate-v2 demonstration. Frozen v1 code and outputs stay
unchanged so the first comparison remains reproducible. Candidate v2 is an
engineering iteration, not a new held-out result.

## SSH ordering revision

The v1 syslog parser records timestamps to whole seconds. The new rule will
count a failure with the same timestamp as a success only when both events
have valid line references in the **same source** and the failure's line
number is smaller. It will not infer order from input-list position or across
different sources. The five-minute window remains inclusive at its start;
the threshold remains three failures for one user and host. The revised
feature extractor uses the same order relation so the rule and ML candidate
see the same failure set. The four existing feature names and the 0.5 ML
threshold stay fixed. Fit the revised ML candidate from the same nine
reviewed controlled-lab development episodes. Report its output on the
existing four validation episodes separately; no held-out v2 score is made.

Test the tie relation on synthetic source lines: a failure before a success
at the same second counts; a later failure, an event from another source,
and an event without a source position do not. Test the full rule and feature
extractor with synthetic logs. Do not use held-out logs as revision tests.

## Network context boundary

Zeek connection rows do not establish whether a port inventory was approved.
Define an explicit authorization-context contract for a change or inventory
record supplied separately from telemetry and scenario labels. The policy
will preserve the frozen rule and ML outputs. If no such record exists, it
returns `context_unavailable` and keeps matched activity for analyst review.
An approved record may mark a matching observed inventory as expected, but
must cite its own record ID, time range, endpoint pair, and port range.
Reject partial or mismatching records. This is a policy demonstration; the
current dataset has no independently sourced change records, so there is no
claim of improved network detection or measured contextual performance.

## Presentation and next evaluation gate

Build a separate label-free offline candidate view for the existing
development and validation cases. It will show v1 and candidate-v2 SSH
decisions with source links, and show frozen network detector outputs plus
the explicit context-availability state. It will not silently replace the
committed v1 dashboard or display scenario labels. After inspecting this
candidate, a future evaluation needs a new predeclared capture plan, frozen
code, independent review with stronger provenance, and fresh held-out groups.

# Post-test engineering candidate: source ordering and network context

The design was fixed in `CANDIDATE_V2_PLAN_2026-11-30.md` (commit `4849b71`)
after the first held-out comparison. This is a **new engineering candidate**,
not a replacement of the frozen v1 result. No H01/H02/NH01/NH02 source is
fitted, tuned, scored, or shown here. The v1 detector files and the two
held-out result JSON files remain unchanged.

## SSH candidate

`ssh_ordered.py` resolves a same-second failure/success tie only when the
events have `#L<number>` references to the same source and the failure's
source line precedes the success line. It rejects equal-time ordering across
sources or without a source position. The threshold remains three failures
for one user and host in five minutes. `ssh_auth_features_ordered.py` applies
the identical relation to the four existing SSH features. The logistic
candidate retains its 0.5 decision threshold and fits only the original
nine reviewed controlled-lab development episodes. The existing OR policy
is reused without modification.

`demo/ssh_ordered_candidate/` contains a label-free `findings.json`, a
separate `evaluation.json`, and the fitted `model.json`. All 15 original
development/validation cases have the same feature vectors and decisions as
v1: none contains an equal-second tie that changes its count. The model ID
therefore remains `ssh-logreg-v0-c3b754d454d7`. The four validation cases
remain separate from fitting. Synthetic tests establish the new ordering
behavior, including a three-failure case where the last failure and success
share a second. This is correctness evidence for the defined rule, not a
measured gain on the opened held-out cases.

## Network authorization context

`network_context_policy.py` accepts an independently supplied approval
record with a reference, approver, UTC interval, endpoint pair, and
destination port range. It checks that **every** event in the observation
fits the record. A partial or mismatching record cannot mark the activity
expected. The policy never changes the rule or ML output: a matched case
without matching context remains `needs_review`; a matched case with matching
approval is `expected_authorized_activity` with the approval reference.
Unavailable detector output is reported as `incomplete`.

No trustworthy approval records are attached to the existing 14 network
development/validation cases. Their context state is therefore
`context_unavailable`; this version makes no claim of network detection
gain. Synthetic tests exercise a matching approval and partial, wrong
endpoint, and wrong time records. The policy treats supplied approval
records as trusted inputs; it does not authenticate the approver or fetch
change tickets. A real integration needs a verified source for those records.

## Common offline view and checks

`demo/unified_candidate_v2/report.html` is a self-contained, label-free
view of the same 29 development/validation observations as the v1 dashboard.
It shows frozen SSH/network detector versions, the SSH ordering candidate,
network context state, Wazuh SSH logtest alert counts, and links to the
verified source lines. It contains no scenario labels or opened held-out
episodes. `preview.png` records a visual check of the rendered first screen.

From the project root, regenerate the candidate and page:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B ssh_ordered_candidate.py
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B unified_candidate_view.py
```

The full suite passed: 82 tests. These include synthetic equal-second SSH
ordering, matching/mismatching network approvals, candidate input split,
source identity, label exclusion from the HTML, and link targets. The old
v1 dashboard and held-out result remain reproducible. Before evaluating a
revised detector, freeze this candidate and collect **new** prospectively
declared held-out cases with stronger review provenance.

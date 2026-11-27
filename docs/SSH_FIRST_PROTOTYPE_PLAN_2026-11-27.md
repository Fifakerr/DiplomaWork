# Predeclared first end-to-end SSH prototype

Prepared on 27 November 2026 before any ML candidate was fitted or scored
against validation episodes. Baseline repository commit: `7b49417`.
This is the December authentication vertical slice from `docs/ROADMAP.md`,
implemented offline because the current host cannot safely support the
proposed Wazuh all-in-one stack. Its rule adapter is the existing Python
baseline. The Zeek `conn.log` sample is available as network metadata and
evidence, but it is not an authentication label or an input to this first
authentication ML candidate.

## Data split and target

- Unit: one complete registered SSH episode with one account, host and
  successful password login. Never split its events across sets.
- Fit on the nine `controlled_lab` episodes assigned `development` whose
  second-review labels agree with the initial operator labels. The two
  hand-authored synthetic development counterexamples are stress checks,
  not training examples.
- The four `validation` episodes are scored only after model and fusion
  parameters are fixed. The N01 group retains its prior pre-commit rule
  replay deviation; neither validation group supports an accuracy claim.
  No held-out test episode currently exists.
- Binary training target: `simulated_attack` is 1; `benign` and
  `benign_unusual` are 0. `uncertain` or disputed reviews are excluded.
  The target is a controlled scenario label, not a claim that telemetry can
  establish authorisation or real compromise.

## Authentication features and model

For the last successful password login in the episode, use only parsed
authentication outcomes for the same user and host in the preceding 300
seconds. Features, in fixed order:

1. `failure_count_5m`: number of matching failed passwords.
2. `failure_span_seconds`: time between first and last matching failure,
   zero for zero or one failure.
3. `last_failure_gap_seconds`: time from the last matching failure to the
   success, zero when there is no failure.
4. `distinct_connection_count_5m`: number of distinct source ports among
   these failures and the success; this counts connections, never the port
   numbers themselves.

Do not use usernames, IP addresses, timestamps as calendar features, source
filenames, rule outputs, Wazuh severities, review text, or labels as model
features. Standardise each feature using only training means and population
standard deviations, substituting scale 1 for a zero-variance feature.
Fit a deterministic full-batch logistic regression with intercept, 1,200
gradient steps, learning rate 0.1, and L2 coefficient 1.0 on weights only.
Initial weights and intercept are zero. The fixed match threshold is 0.5.
The output is an uncalibrated *candidate score*, not an attack probability.
Use Python standard library only so the pipeline installs no package.

## Rule, fusion and display

Keep the frozen Python rule at three failures within five minutes for the
same user and host before success. On each episode, record both rule and ML
results with version IDs, statuses and resolvable evidence references.
`matched`, `no_match`, and `unavailable` are distinct statuses.

The first fusion policy is `ssh-or-v1`: a match from either detector creates
a review finding. If both match, priority is `high`; if only one matches,
priority is `medium`; otherwise no finding. A rule match remains reviewable
when ML is unavailable. Record disagreement and reasons explicitly; priority
is not a probability. Do not change policy based on this validation replay.

One offline command produces a versioned model JSON, a label-free findings
JSON, a separate descriptive evaluation JSON, and a self-contained HTML
analyst view. No service, database, automatic blocking, or live SOC output
is needed for this first prototype.

## Acceptance checks

1. Training artifact lists exactly nine controlled-lab development episode
   IDs and source hashes, never validation or synthetic IDs.
2. All fifteen registered sources replay with explicit year/UTC offset;
   skipped lines remain accountable and evidence references resolve to
   committed source lines.
3. Rule results remain identical to the existing baseline, including no
   alarm for one failure then success and an alarm for three failures then
   success within the five-minute window.
4. ML and rule results are independently reproducible. Fusion preserves
   disagreement and `unavailable` separately from `no_match`.
5. The HTML view shows every scored observation, both detector outcomes,
   priority, reasons, source evidence and version IDs. Scenario labels stay
   in the separate evaluation artifact.
6. The report states sample size, overlap/repetition limits, N01 ordering
   deviation and absence of held-out evidence. No precision, recall or F1
   is presented as an operational estimate.

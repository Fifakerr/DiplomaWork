# Development and Evaluation of a Hybrid AI/ML-Based Cyber Threat Detection Framework for SOC Operations

## SSH rules prototype

The original rules-only baseline uses synthetic Linux/SSH authentication events and `sshd` log lines. Controlled Kali captures add reviewed SSH episodes; a separate network sample links journal outcomes to loopback PCAP connections and Zeek `conn.log` rows. The first offline hybrid prototype below adds an authentication ML candidate and fusion. An optional, isolated Wazuh manager VM is documented in `docs/WAZUH_MANAGER_LAB_2026-11-30.md`; the offline prototype does not depend on it. The Wazuh indexer, dashboard, Filebeat, Docker, and a separate database server are not installed for this project.

Each normalized event has a unique `event_id`, a timezone-aware ISO 8601 `event_time`, `host`, `user`, and `event_type` (`password_failure` or `login_success`). The original normalized episodes remain in `tests/fixtures/ssh_events.json`.

`ssh_parser.py` accepts `Failed password` and `Accepted password` lines from `sshd` and `sshd-session` in `tests/fixtures/*.log`. The caller must supply the year and UTC offset because the syslog timestamp does not contain them. The parser converts times to UTC, sets each event ID and `raw_ref` to `source#L<line number>`, and reports unrecognized or incomplete line references separately. It does not infer missing identities. `tests/fixtures/scenario_labels.json` holds scenario labels separately, including an unusual but benign two-error episode; neither the parser nor rule reads those labels.

For each successful login, the rule finds password failures for the **same user and host** in the preceding **5 minutes**, including the start of the window and excluding the success timestamp. It alerts when there are **at least 3 failures**. A finding contains `evidence_event_ids` that resolve to the original input events, including the successful login. It is a review signal, not proof of an attack.

Run all tests from the project root in Windows PowerShell with Python 3 on `PATH`. The command skips WindowsApps aliases when choosing the interpreter:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B -m unittest discover -s tests -v
```

To replay a synthetic source file offline and print JSON findings and skipped line references:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B replay_ssh.py tests/fixtures/burst_then_success.log --year 2026 --utc-offset=+00:00
```

The replay reads a single small file and does not use scenario labels. It
assumes one year and one fixed UTC offset for that file; it does not infer
year rollover or daylight-saving changes. The original single- and two-error
fixtures produce no findings; the burst fixture produces one. These synthetic
examples are checks of behavior, not a measurement of real-world detection
accuracy.

Thirteen sanitised Kali episodes are in `tests/fixtures/`: three original cases,
two cases from each of `run01` through `run04`, and two paired 24 November
cases. Replay them with
`--year 2026 --utc-offset=-05:00`. Their capture records are in
`docs/SSH_RULES_BASELINE_2026-11-17.md` and the corresponding
`docs/SSH_LAB_RUN0*.md` files. Use `docs/SSH_SAMPLE_PROTOCOL.md` for further
samples.

To reproduce the episode-level rules table from
`tests/fixtures/episodes_manifest.json`, the separate `scenario_labels.json`,
and `evaluation_register.json`:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B evaluate_rules.py
```

The table reports findings and evidence for controlled lab episodes and two
deliberately selected synthetic counterexamples. In the synthetic benign case,
three password typos trigger a finding; in the synthetic attack case, two
failures followed by success do not. These illustrate possible false alarms
and misses under the rule. Scenario labels are assigned by construction,
independently of the detector output. See `docs/SSH_RULE_LIMITS.md` for the
scenario assumptions. This selected set does not estimate detection accuracy
on operational data. Eleven current episodes are `development` examples; the
two `run03` episodes and two paired 24 November episodes are separate
`validation` capture groups. All fifteen initial labels agree with second
reviews reported by the user. The packets are
`docs/SSH_REVIEW_PACKET.md`, `docs/SSH_REVIEW_PACKET_RUN01.md`, and
`docs/SSH_REVIEW_PACKET_RUN02_RUN03.md`, with the `run04` packet in
`docs/SSH_REVIEW_PACKET_RUN04.md`, and
`docs/SSH_REVIEW_PACKET_NETWORK_RUN01.md`; the split method is in
`docs/SSH_EVALUATION_PROTOCOL.md`. Use
`split_policy.py` to calculate a new capture group's split before replay;
the episode report checks registered splits against that policy.

For the next controlled Kali capture, use
`docs/SSH_CAPTURE_AUTOMATION.md` and the `capture_ssh_lab.py` runner. The
runner collects a pre-registered localhost SSH episode and its journal
evidence; it does not add a captured episode to the evaluation register.
The suitability check for external SSH data is in
`docs/SSH_EXTERNAL_DATA_AUDIT_2026-11-22.md`.

The paired SSH journal and loopback PCAP integration check is documented in
`docs/SSH_NETWORK_LAB_2026-11-24.md`. Its six unique journal-to-TCP links
are in `tests/fixtures/ssh_network_join_*_2026-11-24.json`; raw PCAP remains
outside Git. The prior cross-date capture is retained only as a diagnostic
record in `docs/SSH_NETWORK_CAPTURE_ABORTED_2026-11-23.md`.

The prior-stage audit, including the Wazuh hardware/OS gap and its offline
fallback, is `docs/PREPROTOTYPE_AUDIT_2026-11-27.md`. The data contracts are
in `docs/TELEMETRY_CONTRACTS.md`. A real Zeek `conn.log` sample from the same
PCAP and its six journal links are documented in
`docs/ZEEK_SSH_SAMPLE_2026-11-27.md`.
The later Kali storage expansion and independent VM clone on V: are recorded
in `docs/KALI_STORAGE_EXPANSION_2026-11-27.md`.
The full published CSE-CIC-IDS2018 14 February flow CSV audit is in
`docs/CSE_CIC_IDS2018_FULL_FLOW_AUDIT_2026-11-27.md`; its raw source remains
outside Git and is not used to fit the SSH or network model.

## First offline SSH hybrid prototype

The frozen plan is in `docs/SSH_FIRST_PROTOTYPE_PLAN_2026-11-27.md`. Run the
complete demonstration from the project root in PowerShell:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B ssh_first_prototype.py --output-dir demo/ssh_first_prototype
```

It needs only Python 3 and committed fixtures. Open
`demo/ssh_first_prototype/report.html` locally to inspect all 15 episodes,
rule and ML results, fusion priority, versions, and source-line evidence.
`findings.json` is the label-free analyst output; `source_map.json` resolves
source IDs to fixtures; `evaluation.json` holds labels and a descriptive
comparison separately; `model.json` records the nine reviewed controlled-lab
development episodes used for training. The model score is uncalibrated.

The rule still requires at least three failures for the same user and host
within the preceding five minutes. The ML candidate and `ssh-or-v1` fusion
produce the same matches as the rule on this small selected set, so this
demonstration shows no detection gain from ML. The 11 development and four
validation episodes are repeated controlled scenarios, with no held-out test
set. See `docs/SSH_FIRST_PROTOTYPE_RESULT_2026-11-27.md` for the exact results
and limitations.

## Optional Wazuh SSH baseline comparison

The separate [Wazuh comparison report](demo/wazuh_ssh_baseline/report.html)
shows all 15 registered SSH episodes, the Python rule result, independently
reviewed scenario label, Wazuh 4.14.11 per-line alerts, and links to the
original log lines. Wazuh's alerts are not an episode-level attack decision.
The comparison is descriptive; it does not change the existing detector,
training data, or review labels. Re-render the committed snapshot offline:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B compare_wazuh_ssh.py
```

To recapture Wazuh output from the local VM, use the commands and source
checks in `docs/WAZUH_MANAGER_LAB_2026-11-30.md`.

## Network rule development sample

The first separate network case is an offline Zeek `conn.log` replay from a
controlled Kali loopback capture. Run its label-free rule output from the
project root:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B replay_network.py
```

The rule finds at least eight distinct destination ports from one origin to
one responder within 30 seconds. It ignores 25 connections to one service
and matches both a permitted inventory and a simulated sweep, with Zeek
source-line evidence. The raw PCAP stays in ignored `lab_inbox`; the 57-row
Zeek source and separate construction labels are committed fixtures. See
`docs/NETWORK_DEV_RULE_RESULT_2026-11-27.md` for the capture provenance and
limits. This rule replay is an engineering sample; the later ML candidate is
documented below.

The second controlled network group, ND02, adds slow and fast multiport
activity. Its [capture and frozen-rule result](docs/NETWORK_ND02_RESULT_2026-11-27.md)
and [independent review packet](docs/NETWORK_ND02_REVIEW_PACKET_2026-11-27.md)
are separate. A user-forwarded second review of all five scenarios is
recorded separately from the detector output; see the result document for
the provenance and limits.

## Label-free network episode features

Generate the eight ND01/ND02 feature records from the committed Zeek sources:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B extract_network_features.py
```

The output is `demo/network_features.json`. Only the nested `features` object
is a future model input; group, split, observation ID, and source references
are provenance. See `docs/NETWORK_FEATURES_V1_2026-11-29.md` for definitions
and limits. This command only extracts features; the later ML command fits on
these eight development episodes.

The separately preassigned ND03 validation capture is documented in
`docs/NETWORK_ND03_CAPTURE_RESULT_2026-11-29.md`; its frozen rule and feature
replay is in `docs/NETWORK_ND03_VALIDATION_RESULT_2026-11-29.md`. The
reviewer-only packet is `docs/NETWORK_ND03_REVIEW_PACKET_2026-11-29.md`.
ND03 is excluded from the default development feature command. A user-forwarded
second review of all six scenarios is recorded separately from detector output.

## First offline network ML candidate

The [frozen experiment plan](docs/NETWORK_FIRST_ML_PLAN_2026-11-30.md)
uses a standard-library logistic candidate trained on the eight ND01/ND02
development episodes. Run the offline comparison from the project root:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B network_first_candidate.py --output-dir demo/network_first_candidate
```

The command writes a versioned model, label-free analyst findings and HTML,
and a separate descriptive evaluation JSON. ND03 was scored only after the
implementation was frozen; its six episodes did not fit the model or scaler.
At the fixed threshold 0.5, the model matched none of the 14 selected cases;
the frozen rule matched seven. See
[the first network ML result](docs/NETWORK_FIRST_ML_RESULT_2026-11-30.md)
and [the offline analyst view](demo/network_first_candidate/report.html).
The selected single-VM data and absence of a held-out group at the time of
this comparison preclude an operational accuracy claim.

## Prospectively declared challenge groups

Four new groups, two SSH and two network, with five cases each are fixed in
[the pre-capture plan](docs/HELDOUT_FOUR_GROUP_PLAN_2026-11-30.md). Exact
detector-code hashes and the baseline commit are in
`plans/heldout_freeze_2026-11-30.json`. The two raw network PCAPs and their
receipts are retained outside Git on V:; see
[the source-stage record](docs/NETWORK_HOLDOUT_CAPTURE_2026-11-30.md).
Both SSH groups were captured and verified; their ten pseudonymised journals
and reviewer packets are committed. See
[the SSH source record](docs/SSH_HOLDOUT_CAPTURE_2026-11-30.md).
Both network PCAPs were also replayed offline with the frozen Zeek 9.0.1;
their 48 and 56 audited connection rows and reviewer packets are committed.
The [independent review cover](docs/HELDOUT_REVIEW_COVER_2026-11-30.md)
and four source packets are available as a five-file archive under ignored
`lab_inbox/heldout-review-2026-11-30.zip` for forwarding to a reviewer.
The user-forwarded review and one-time comparison are now recorded in
[the held-out result](docs/HELDOUT_RESULT_2026-11-30.md). The first 18 review
bases match an earlier assistant example verbatim, so the report qualifies
the review's independence. The frozen SSH rule, ML, and OR fusion each yielded
2 TP, 2 FP, 4 TN, and 2 FN on ten selected SSH cases. The network rule yielded
the same counts on ten selected network cases; network ML matched none.
These groups remain excluded from model fitting and the existing dashboard.
The committed outputs are
[`findings.json`](demo/heldout_2026-11-30/findings.json) and
[`comparison.json`](demo/heldout_2026-11-30/comparison.json). The 20 opened
cases are no longer untouched test data for future model revisions.

## Post-test engineering candidate

The [candidate-v2 result](docs/CANDIDATE_V2_RESULT_2026-11-30.md) fixes
same-second SSH ordering using source-line position, while preserving the
frozen v1 files and comparison. It fits the SSH model only on the original
nine development cases and shows decisions on the existing validation cases;
it does not score the opened held-out groups. A separate network context
policy requires an independently supplied approval record. None exists for
the current network fixtures, so the policy reports context as unavailable.

Open the [common candidate view](demo/unified_candidate_v2/report.html) to
compare SSH v1 and v2 outputs and inspect network context status across the
original 29 development/validation cases. The page excludes scenario labels
and provides source-line links. Its [preview](demo/unified_candidate_v2/preview.png)
shows the first screen. Run the two regeneration commands in the result
document after any change to candidate code.

## Frozen v2 challenge demonstration

The separate [ten-case challenge result](docs/V2_CHALLENGE_RESULT_2026-12-01.md)
was scored once after the source packets and user-relayed review were
committed. Regenerate its **label-free**, read-only page from the frozen
`findings.json` and verified SSH/Zeek source fixtures:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B v2_challenge_dashboard.py
```

Open [the challenge page](demo/v2_challenge_2026-12-01/report.html) or its
[preview](demo/v2_challenge_2026-12-01/preview.png). It shows five SSH cases
with frozen v1/v2 rule, ML, and OR outcomes; five network cases with rule,
ML, and schedule-context status; and links to verified source lines. It
does not read review labels or `comparison.json`. The [walkthrough](docs/V2_CHALLENGE_DEMO_2026-12-01.md)
explains the page and its limits. The older 29-case candidate view above
remains a development/validation demonstration.

The [v3 error analysis and development plan](docs/V3_ERROR_ANALYSIS_AND_DEVELOPMENT_PLAN_2026-12-01.md)
records the SSH and network failure modes, new group-level data splits, and
acceptance gates. It is a plan, not an implemented or scored v3 candidate.
The separate [SSH context-policy candidate](docs/SSH_V3_CONTEXT_CONTRACT_2026-12-01.md)
now implements a narrow, prior laboratory record check with synthetic tests.
It has not been scored on the opened held-out cases or connected to live
approval records.
The [3 December v3 development registration](docs/V3_DEVELOPMENT_PRECAPTURE_2026-12-03.md)
records exact new SSH and network actions, narrow laboratory schedules, UTC
slots, and a pre-capture code/data hash freeze. It is not a capture result.
The [v3 candidate registry](docs/V3_CANDIDATE_REGISTRY_2026-12-03.md)
fixes the behavior targets, candidate rules/model settings, and later
validation decision before new data are scored.
The [v3 development capture result](docs/V3_DEVELOPMENT_CAPTURE_RESULT_2026-12-03.md)
records 20 complete controlled cases across two SSH and two network groups,
their source audits, and the excluded partial attempts. The user-confirmed
independent review response and the V3ND3-A intent disagreement are recorded
in [the review result](docs/V3_DEVELOPMENT_REVIEW_2026-12-07.md). Fixed v3
candidate fitting and in-sample development replay are in
[the candidate result](docs/V3_DEVELOPMENT_CANDIDATE_RESULT_2026-12-08.md).
Later validation remains; these sources are not a v3 held-out evaluation.

## Combined offline analyst view

Regenerate one self-contained, read-only HTML screen for both cases from the
committed detector outputs and source fixtures:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B unified_offline_dashboard.py --output demo/unified_offline_dashboard/report.html
```

Open [the combined dashboard](demo/unified_offline_dashboard/report.html)
locally. It shows all 15 SSH and 14 network episodes, separate rule and ML
outputs, versions, disagreements, and clickable source-line evidence. The
SSH rows also show Wazuh 4.14.11 logtest alerts for every original SSH line;
network Wazuh output is marked unavailable. Wazuh alerts remain per-line
observations, not episode attack decisions. SSH retains its existing OR fusion
result. Network has no fusion policy yet. The view reads no evaluation-label
files and starts no service. See
[the demonstration guide](docs/UNIFIED_OFFLINE_DASHBOARD_2026-11-30.md).

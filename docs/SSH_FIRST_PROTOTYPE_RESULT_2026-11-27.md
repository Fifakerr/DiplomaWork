# First offline SSH hybrid prototype: implementation and result

Date: 27 November 2026. This is the first authentication vertical slice of
the framework, run on selected controlled episodes. The plan and parameters
were recorded in `SSH_FIRST_PROTOTYPE_PLAN_2026-11-27.md` at commit `eb583f6`.
The implementation and tests were committed as `c8cfe74` before the first
full replay against the four registered validation episodes. The training-only
preflight used nine development episodes and returned model ID
`ssh-logreg-v0-c3b754d454d7`.

## What ran

`ssh_first_prototype.py` independently replays the existing Python SSH rule
and a standard-library logistic regression candidate on each complete
episode. Each candidate receives the same parsed authentication outcomes.
The ML feature window is the preceding 300 seconds for the same user and host;
the score threshold is 0.5. The rule requires at least three failed passwords
in that window before a successful login. Fusion policy `ssh-or-v1` creates a
review finding if either detector matches and retains both individual results.

The model was fitted only on the nine reviewed controlled-lab development
episodes. Two deliberately constructed synthetic development episodes were
reserved as stress checks. Four lab validation episodes were scored after
the code and policy freeze. No held-out test episode exists. The output files
are `demo/ssh_first_prototype/model.json`, `findings.json`, `source_map.json`,
`evaluation.json`, and `report.html`. The analyst JSON and HTML contain no
scenario labels; the separate evaluation file contains them. All 15 episode
sources and source-line evidence references are resolvable through the
committed fixtures and source map.

## Observed results on the selected cases

| Set | Episodes | Rule matches | ML matches | Fusion findings | Rule/ML disagreements |
|---|---:|---:|---:|---:|---:|
| Development, including two synthetic stress cases | 11 | 5 | 5 | 5 | 0 |
| Validation | 4 | 2 | 2 | 2 | 0 |
| All displayed | 15 | 7 | 7 | 7 | 0 |

The ML candidate made **the same binary decision as the rule in every
displayed episode**. OR fusion therefore found no extra case and removed no
finding. Of the seven findings, three are scenarios labelled
`benign_unusual`; three scenarios labelled `simulated_attack` had no finding.
The synthetic three-typo authorised login triggers both detectors; the
synthetic two-failure simulated attack triggers neither. The similar run03
lab pair has the same pattern. These cases show that the telemetry pattern
does not establish authorisation, and the current ML features do not resolve
that ambiguity.

## Verification and limits

The prototype test suite checks development-only fitting, deterministic
model and output generation, evidence line resolution and source hashes,
parity with the earlier rule baseline, separation of labels from analyst
artifacts, and both directions of rule/ML disagreement plus unavailable ML.
The HTML report was opened locally to inspect the table and evidence view.
The single test command and the single prototype command are in the root
README.

This comparison is descriptive. Most episodes repeat a small number of
scripted behaviours on one Kali VM; development and validation patterns
overlap. The paired N01 validation capture has a previously disclosed
pre-commit rule replay deviation. The model score is uncalibrated, and
neither score nor finding priority is a probability of compromise. Precision,
recall, F1, and operational accuracy are not estimated from this set.

Wazuh was not installed or tested: the host/guest capacity and supported-OS
gap is recorded in `PREPROTOTYPE_AUDIT_2026-11-27.md`. The current rule adapter
is Python, not a verified Wazuh rule. A real Zeek `conn.log` sample and six
SSH journal-to-network links exist, but network rows were deliberately not
used as authentication labels or ML features for this first slice. No live
SOC alerting, database, automatic blocking, network detector, or independent
held-out evaluation is claimed.

The next experimental need is new, more varied authorised and simulated
access episodes with a genuine held-out capture group. Before promoting the
hybrid detector, compare candidates on those groups and test the rule
against Wazuh Logtest on a supported machine with adequate resources.

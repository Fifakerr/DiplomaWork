# Development and Evaluation of a Hybrid AI/ML-Based Cyber Threat Detection Framework for SOC Operations

## SSH rules prototype

This is a rules-only prototype using synthetic Linux/SSH authentication events and `sshd` log lines. It does not use Wazuh, Zeek, Docker, a database, or ML.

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

Five sanitised Kali episodes are in `tests/fixtures/`: the original one- and
two-error benign cases and three-error attack simulation, plus a new
legitimate three-error case and two-error attack simulation. Replay them with
`--year 2026 --utc-offset=-05:00`. The original check is in
`docs/SSH_RULES_BASELINE_2026-11-17.md`; the new capture record is in
`docs/SSH_LAB_RUN01_2026-11-22.md`. Use `docs/SSH_SAMPLE_PROTOCOL.md` for
further samples.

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
on operational data. The table shows that every current episode is a
development example; the original five initial labels agree with a second
review reported by the user, while the two new Kali labels await review. The
reviewer packets are `docs/SSH_REVIEW_PACKET.md` and
`docs/SSH_REVIEW_PACKET_RUN01.md`; the split method is in
`docs/SSH_EVALUATION_PROTOCOL.md`. Use
`split_policy.py` to calculate a new capture group's split before replay;
the episode report checks registered splits against that policy.

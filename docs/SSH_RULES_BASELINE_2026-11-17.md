# Rules-only SSH laboratory check

The rule alerts on at least three password failures for the same account and
host in the five minutes before a successful login. These three controlled
episodes came from the same Kali VM, account, and host on 17 November 2026.
The operator recorded each scenario independently of detector output. Labels
remain in `tests/fixtures/scenario_labels.json`; a second reviewer has not
yet checked them.

| Episode | Scenario label | SSH failures then success | Parsed / skipped lines | Findings |
|---|---|---:|---:|---:|
| `lab_ssh_one_failure_2026-11-17.log` | `benign` | 1 + 1 | 2 / 3 | 0 |
| `lab_ssh_two_failures_2026-11-17.log` | `benign_unusual` | 2 + 1 | 3 / 5 | 0 |
| `lab_ssh_2026-11-17.log` | `simulated_attack` | 3 + 1 | 4 / 6 | 1 |

The two benign episodes were separated by more than five minutes and also
produced no finding when replayed as one event stream. Replaying all three
laboratory episodes as one event stream produced only the attack finding. It
links to lines 2, 4, 6, and 9 of its sanitised source. PAM and connection
status messages were reported as skipped; they did not inflate the password
failure count. The README test command runs the parser, replay, rule, and
evidence checks on these and the synthetic fixtures.

This is a reproducibility and traceability check on three deliberately chosen
episodes. It does not estimate real-world precision, recall, false-positive
rate, or detection latency. The attack sample provenance is in
`docs/SSH_LAB_SAMPLE_2026-11-17.md`; the benign sample hashes and capture
details are in `docs/SSH_LAB_BENIGN_SAMPLES_2026-11-17.md`.

The machine-readable episode boundaries and source settings are in
`tests/fixtures/episodes_manifest.json`. The separate scenario labels are in
`tests/fixtures/scenario_labels.json`. Run `evaluate_rules.py` using the
README command to regenerate the episode-level table with evidence IDs.

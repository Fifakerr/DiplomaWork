# Selected SSH rule counterexamples

The rules-only detector alerts after at least three password failures for the
same user and host in the five minutes before a successful login. The two
synthetic episodes below are deliberately selected to expose its limits. Their
labels are defined by the scenario, kept in
`tests/fixtures/scenario_labels.json`, and never passed to the detector.

| Episode | Scenario truth by construction | Expected rule result | Interpretation |
|---|---|---|---|
| `synthetic_benign_three_typos` | An authorised user mistypes a password three times, then logs in successfully. `benign_unusual`. | One finding referencing lines 1–4. | False alarm for this constructed scenario. |
| `synthetic_attack_two_failures` | An unauthorised actor makes two failed guesses, then obtains a valid password and logs in. `simulated_attack`. | No finding. | Miss for this constructed scenario. |

Both files are invented `sshd` lines dated 18 November 2026 at UTC+00:00, not
Kali captures. The second scenario's attacker identity and lack of
authorisation cannot be inferred from the log text; those facts are part of
the stated simulation. Likewise, three failures do not prove malicious
intent. The event stream alone cannot distinguish these cases reliably.

Run `evaluate_rules.py` using the README command to reproduce the seven-row
table. Its `sample_kind` column separates these synthetic checks from the
five controlled Kali episodes. The newer Kali pair reproduces the same rule
limits in a local VM; see `docs/SSH_LAB_RUN01_2026-11-22.md`. This
intentionally chosen set has no valid precision, recall, or
false-positive-rate estimate. A later evaluation needs
more complete episodes with labels reviewed independently of rule output and
a predeclared split before any tuning.

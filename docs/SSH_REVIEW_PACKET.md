# SSH episode packet for an independent second reviewer

Read this packet and the listed sanitised logs before viewing
`scenario_labels.json`, rule findings, tests, or the other SSH case notes.
The scenario descriptions below come from the operator or from a synthetic
scenario author. A log can show password outcomes, but it cannot establish
who was authorised or what a person intended.
The Kali log lines are from 17 November 2026 at UTC-05:00; the invented
lines are from 18 November 2026 at UTC+00:00. The episode manifest contains
the exact UTC bounds.

| Episode ID | Source log | Scenario record available to reviewer |
|---|---|---|
| `lab_ssh_one_failure_2026-11-17` | `tests/fixtures/lab_ssh_one_failure_2026-11-17.log` | In the authorised Kali lab, the operator deliberately entered one wrong password, then the correct password for the same account. |
| `lab_ssh_two_failures_2026-11-17` | `tests/fixtures/lab_ssh_two_failures_2026-11-17.log` | In the same lab, the operator deliberately entered two wrong passwords in separate connections, then the correct password for the same account. |
| `lab_ssh_2026-11-17` | `tests/fixtures/lab_ssh_2026-11-17.log` | In the same lab, the operator staged a credential-guessing exercise: three wrong passwords followed by a correct password for the same account. This was a simulation, not an actual account compromise. |
| `synthetic_benign_three_typos` | `tests/fixtures/benign_three_typos_then_success.log` | Invented scenario: an authorised user mistypes a password three times and then logs in. These are constructed syslog lines, not a Kali capture. |
| `synthetic_attack_two_failures` | `tests/fixtures/attack_two_failures_then_success.log` | Invented scenario: an unauthorised actor makes two failed guesses, then obtains a valid password and logs in. These are constructed syslog lines, not a Kali capture. |

For each episode, return a separate record with `episode_id`, your label
(`benign`, `benign_unusual`, `simulated_attack`, or `uncertain`), a short basis,
your reviewer ID, and the UTC review time. `benign_unusual` means a benign
scenario that resembles suspicious activity. Use `uncertain` when the supplied
action record does not support a stronger label. Do not infer intent from the
number of failures or from a detector finding. The second review remains
pending until an actual reviewer returns these records.

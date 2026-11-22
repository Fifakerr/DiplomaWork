# SSH run01 packet for an independent second reviewer

Read only this packet and the two sanitised logs below before seeing initial
labels, rule findings, tests, or `docs/SSH_LAB_RUN01_2026-11-22.md`. Both logs
come from the user-authorised Kali VM on 22 November 2026 at UTC-05:00. The
operator supplied the scenario descriptions. SSH logs show authentication
outcomes but cannot prove a person's authorisation or intent.

| Episode ID | Sanitised log | Scenario record |
|---|---|---|
| `lab_ssh_benign_three_2026-11-22` | `tests/fixtures/lab_ssh_benign_three_2026-11-22.log` | The legitimate lab user deliberately mistyped the password three times, then entered the correct password for the same account. |
| `lab_ssh_attack_two_2026-11-22` | `tests/fixtures/lab_ssh_attack_two_2026-11-22.log` | The operator staged a credential-guessing exercise: two incorrect passwords followed by the correct password for the same lab account. This was a simulation, not an actual compromise. |

For each episode, return `episode_id`, a label (`benign`, `benign_unusual`,
`simulated_attack`, or `uncertain`), a short basis, reviewer ID, and review
completion time in UTC. `benign_unusual` means a benign action resembling
suspicious behavior. Choose `uncertain` if the supplied scenario record is
insufficient; do not infer intent from the count of failures or any detector
output. These two second reviews are currently pending.

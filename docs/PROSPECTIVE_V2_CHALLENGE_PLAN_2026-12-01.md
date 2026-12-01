# New prospectively declared v2 laboratory challenge

Prepared before capture or scoring of these groups. The candidate baseline
is commit `5631f1b`. The opened H01/H02/NH01/NH02 groups are not reused to
fit, tune, or evaluate the revised candidate. This is a purpose-built
single-VM challenge, not a random SOC sample or an operational accuracy
estimate.

## Fixed groups and interpretation

| Group | Cases | Construction | Expected capture |
|---|---|---|---|
| `ssh-holdout-20261201-run01` | S2-A..E | Two ordinary authorised logins, authorised three-error login, simulated three-error and two-error guesses | 9 failed and 5 accepted password events in separate connections; at least 301 s between episodes |
| `network-holdout-20261201-run01` | N2-A..E | Service traffic, two authorised inventories, two unscheduled simulated sweeps | 58 Zeek TCP rows; at least 35 s between episodes |

The plan files are in `plans/`. All actions use only Kali's `127.0.0.1`.
One SSH source contains one bounded episode. The network group has one
continuous PCAP and five nonoverlapping episode bounds. A failed or partial
capture is diagnostic and cannot be silently included.

The project-authored network inventory schedule is
`plans/approved_network_activity_2026-12-01.json`. It was created before
capture, separately from detector output and reviewer labels. It covers
loopback endpoints and only ports 32400–32408 and 32500–32509 during its
declared UTC interval. The two unscheduled simulations use different ports.
The context policy will select a record by complete event, endpoint, port,
and time coverage, never by case ID or reviewer label. This schedule is an
explicit laboratory input, **not** an independently verified organisational
approval. Its broad time window and scenario design limit the generality
of any apparent improvement.

## Freeze and evaluation gate

Before capture, commit these plans, the schedule, a manifest of exact code
hashes, and the one-time evaluator. Preserve raw SSH journals and PCAP on V:
outside Git. Audit pseudonymisation, hashes, event counts, Zeek rows, and
source references. Produce reviewer packets containing source lines, operator
records, and the pre-capture laboratory schedule, without construction
labels, features, scores, or detector results. Obtain and record a fresh user-forwarded
review with reviewer ID and UTC time before the first held-out score. Keep
reviewer provenance limits explicit.

The locked comparison uses one case per episode. It reports SSH v1 rule,
v2 rule, the fixed logistic candidate, and the unchanged OR policy separately;
network rule, fixed network ML, and context policy are reported separately.
The positive research label is `simulated_attack`; `benign` and
`benign_unusual` are negative. A context status of `needs_review` is a review
queue decision, not proof of attack. Exclude uncertain or disputed reviews.
Report confusion counts and case-level evidence with no retuning. The v2 SSH
ordering fix is specifically tested only if a captured episode has an
equal-second failure before success; otherwise state that the capture did
not exercise that corner case.

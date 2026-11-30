# SSH episode review and data split protocol

## Current register

`tests/fixtures/episodes_manifest.json` records the fifteen complete episode
bounds and source settings. `tests/fixtures/scenario_labels.json` holds the
initial operator or author labels separately from SSH events and detector input.
`tests/fixtures/evaluation_register.json` records capture groups, split
assignments, and second-review records. Eleven current episodes are
`development`: three older Kali episodes share one capture group, six newer
Kali episodes occupy `run01`, `run02`, and `run04`, and two hand-authored
counterexamples share another group. The two `run03` Kali episodes and the
two paired 24 November episodes form two separate `validation` capture groups.
The latter group's second review is recorded, but its initial pre-commit test
execution is disclosed in `docs/SSH_NETWORK_LAB_2026-11-24.md`; it is not
used for quantitative validation. The other normalised synthetic fixtures are unit
tests, not entries in this episode register. No held-out test observation exists.

On 22 November 2026, the user forwarded a colleague's five labels and
written bases, and supplied `2026-11-22T11:43:32Z` as the review completion
time. The user stated that the colleague saw only the reviewer packet and
logs before replying. `reviewer-02` is a project pseudonym assigned to that
colleague; their identity was not independently verified. The responses are
transcribed verbatim in the register. All five labels agree with the initial
scenario labels. This checks the documented scenario interpretation, not
operational ground truth or detector accuracy.

The two Kali episodes captured in `ssh-20261122-run01` have initial scenario
labels supported by the pre-capture plan. The user forwarded a colleague's
two labels and written bases, confirmed that the colleague saw only the new
reviewer packet and logs, and confirmed that `reviewer` and `2026-11-22T12:46:12Z`
apply to both responses. The colleague's identity and packet access were not
independently verified by this project. Both labels agree with the initial
scenario labels; the responses are transcribed verbatim in the register.
The reviewer-only packet is `docs/SSH_REVIEW_PACKET_RUN01.md`. The first
literal label was committed after its replay, while its benign action was
recorded before capture; this timing is disclosed in
`docs/SSH_LAB_RUN01_2026-11-22.md`.

The `run02` and `run03` groups were pre-registered together in
`docs/SSH_CAPTURE_PLAN_2026-11-22_RUN02_RUN03.md`. `run02` is development;
`run03` is validation. The four action labels, capture bounds, and sanitised
logs were registered before `run03` was first replayed. Its first rule result
was inspected only after commit `6a16709`. The user forwarded four review
labels and written bases, and confirmed that the colleague saw only
`docs/SSH_REVIEW_PACKET_RUN02_RUN03.md`, without the assistant's hypothetical
labels. The user confirmed that `reviewer` and `2026-11-22T13:28:08Z` apply
to all four cases. The colleague's identity and packet access were not
independently verified by this project. All four responses are transcribed
verbatim in the register and agree with the initial scenario labels. The one
validation group is too small and too similar to development examples for
operational accuracy claims, and no rule change has been made from its
observations.

The `run04` development group was pre-registered in
`docs/SSH_CAPTURE_PLAN_2026-11-22_RUN04.md` and commit `b3ec817` before its
first live automated capture. Its two source intervals, initial action
labels, and split were entered before the first rule replay. Both capture
actions completed, with source hashes and reversible pseudonymisation checked.
The user forwarded the colleague's two labels and written bases, and
confirmed that the colleague saw only `docs/SSH_REVIEW_PACKET_RUN04.md`,
without the assistant's example answers. The user reported `reviewer` and
`2026-11-22T14:44:38Z` for both cases. The colleague's identity and packet
access were not independently verified by this project. Both responses are
transcribed verbatim in the register and agree with the initial labels. This
group repeats a controlled scenario on the same VM and adds no operational
accuracy estimate.

The paired SSH and PCAP group `ssh-20261124-run01` was pre-registered as
`validation` in `c03b49d`. The user forwarded two reviewer labels and written
bases, confirmed that the colleague saw only the N01 packet without the
assistant's example labels or rule results, and reported `reviewer` and
`2026-11-27T10:14:21Z` for both cases. The colleague's identity and packet
access were not independently verified. Both labels agree with the initial
scenario labels. The pre-commit detector execution and other limits are
documented in `docs/SSH_NETWORK_LAB_2026-11-24.md`; this group is not used
for a quantitative validation claim.

The packet uses neutral case codes so the reviewer does not see episode IDs
containing scenario words. Transcribe returned labels using this mapping:

| Packet case | Registered episode ID |
|---|---|
| `R02-A` | `lab_ssh_run02_benign_one_2026-11-22` |
| `R02-B` | `lab_ssh_run02_attack_three_2026-11-22` |
| `R03-A` | `lab_ssh_run03_benign_three_2026-11-22` |
| `R03-B` | `lab_ssh_run03_attack_two_2026-11-22` |
| `R04-A` | `lab_ssh_run04_benign_two_2026-11-22` |
| `R04-B` | `lab_ssh_run04_attack_three_2026-11-22` |
| `N01-A` | `lab_ssh_paired_benign_one_2026-11-24` |
| `N01-B` | `lab_ssh_paired_attack_three_2026-11-24` |

## Independent second review

1. Give a second reviewer only the packet for the relevant capture group
   (`docs/SSH_REVIEW_PACKET.md`, `docs/SSH_REVIEW_PACKET_RUN01.md`,
   `docs/SSH_REVIEW_PACKET_RUN02_RUN03.md`,
   `docs/SSH_REVIEW_PACKET_RUN04.md`, or
   `docs/SSH_REVIEW_PACKET_NETWORK_RUN01.md`) and any sanitised source logs it
   references separately. Hide initial labels, rule outputs, test
   assertions, and this evaluation table until their records are submitted.
2. The reviewer checks that each log matches its stated action sequence and
   assigns a scenario label from the action record. They record an explanation,
   reviewer ID, and UTC time. They may choose `uncertain`; log content alone
   cannot prove authorisation or intent.
3. Enter the returned record under that episode's `second_review` in the
   evaluation register, without changing the initial label. The report
   shows `agreed` if both labels match and `disputed` otherwise. Resolve a
   dispute with a third reviewer and a separate adjudication record before
   using the episode for any future quantitative evaluation.
4. Keep synthetic cases identified as synthetic. Agreement on their intended
   labels verifies construction, not operational ground truth.

The review object has this form once a real review exists:

```json
{
  "reviewer_id": "reviewer-02",
  "reviewed_at_utc": "2026-11-22T12:00:00Z",
  "label": "uncertain",
  "basis": "Example explanation; replace with the actual reviewer's words."
}
```

The object above is a format example, not a completed review.

## Predeclared split for new SSH captures

- The unit is a complete episode. Record its capture start/end, source,
  scenario basis, and `group_id` before replaying the detector. All episodes
  from one capture run belong to one group; if two runs reuse the same raw
  interval or are parts of one staged session, merge them into one group.
- Name each new group `ssh-YYYYMMDD-runNN` at capture start, using a valid
  date and a two-digit sequential run number for that date. Assign its split
  deterministically with `int(SHA256(group_id UTF-8).hexdigest(), 16) % 10`:
  values 0–5 mean `development`, 6–7 `validation`, and 8–9 `held_out_test`. Record the
  assignment before reading any detector result. Do not move a group because
  its label mix or detector outcome is inconvenient. The five existing
  episodes are a documented exception: all were exposed during development.
- `split_policy.py` prints the assigned split for a proposed group ID.
  `evaluate_rules.py` validates every registered assignment against the same
  policy and rejects malformed group IDs or wrong splits. The check cannot
  prove that a group ID was recorded before capture, that run numbers were
  sequential, or that all captures were included; preserve a dated capture
  record for those claims.
- Use development episodes to change parsing and rule candidates. Use
  validation episodes for candidate selection. Freeze parser, rule, threshold,
  window, and evaluation code before opening held-out test results; run the
  final comparison once on those episodes. Never split the lines or events of
  one episode across sets. Synthetic examples remain development checks and
  are excluded from held-out metrics.
- The two prospectively declared challenge groups in
  `docs/HELDOUT_FOUR_GROUP_PLAN_2026-11-30.md` use
  `ssh-holdout-20261130-run01` and `ssh-holdout-20261130-run02`. Their
  `held_out_test` assignment is fixed by the explicit prefix before capture;
  it is not selected through the hash buckets above. They must not be
  renamed, reassigned, used for tuning, or represented as a random sample.
  `split_policy.py` validates both naming schemes. Future ordinary captures
  continue to use sequential `ssh-YYYYMMDD-runNN` names and hash assignment.
- Before reporting any rate, require independently reviewed and resolved
  labels, nonempty positive and negative classes in the relevant set, enough
  separate capture groups to support the claim, and the same episode units
  for every detector being compared. If the hash assignment leaves a set or
  class empty, collect more groups under the same rule; do not reshuffle.
  Report that repeated scenarios and a shared Kali VM still limit external
  validity, even if groups do not overlap.

This protocol defines the split and review gate. It does not claim that a
held-out set or an accuracy estimate exists yet.

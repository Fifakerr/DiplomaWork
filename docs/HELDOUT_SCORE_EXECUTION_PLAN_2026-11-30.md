# Held-out review record and one-time scoring command

This record precedes the first detector or ML replay of the four held-out
groups. The baseline and source freezes are described in
`HELDOUT_FOUR_GROUP_PLAN_2026-11-30.md`,
`SSH_HOLDOUT_CAPTURE_2026-11-30.md`, and
`NETWORK_HOLDOUT_CAPTURE_2026-11-30.md`.

The user forwarded one colleague response covering all 20 cases. They
confirmed that the colleague saw only the case packet and that reviewer ID
`reviewer` and completion time `2026-11-30T15:06:34Z` apply to every row.
The labels and bases are transcribed in
`tests/fixtures/heldout_second_review_2026-11-30.json`. All 20 labels agree
with the separately sealed construction labels; there are no `uncertain`
rows. This is a user-reported review, not an independently verified reviewer
identity or proof of packet isolation.

There is an additional provenance concern: the first 18 short bases match
the assistant's example bases to the user **word for word**. The user says
the colleague saw only the packet, but the reason for this overlap is not
known. The comparison will retain the review, disclose this concern, and
avoid a strong claim of independent ground truth.

The committed `evaluate_heldout_once.py` script verifies all 12 frozen
detector-code hashes and all source hashes, fits both candidate models only
on their existing development data, scores each held-out case once, and
reads the reviewer and construction labels only after scoring. It uses the
frozen SSH rule (3 failures then success in 5 minutes), SSH ML threshold
0.5 and SSH OR fusion. It uses the frozen network rule (8 distinct destination
ports in 30 seconds) and network ML threshold 0.5. Network fusion has not
been defined and will not be invented for this comparison.

From the project root, execute this exactly once after committing this plan,
the review JSON, and the script:

```powershell
& 'C:\Users\emilp\AppData\Local\Python\bin\python.exe' -B evaluate_heldout_once.py
```

The command writes label-free `demo/heldout_2026-11-30/findings.json` and a
separate `comparison.json`. An existing result file blocks a second run.
Report confusion counts by modality and detector, exclusions, label
disagreements, rule/ML disagreements, and source-line evidence. Treat these
20 deliberately designed cases as a descriptive stress test of the frozen
prototype, not as an unbiased estimate for operational SOC traffic.

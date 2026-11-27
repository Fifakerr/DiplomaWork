# SSH laboratory sample and episode labels

## Current status

The repository contains synthetic SSH episodes and thirteen sanitised Kali
laboratory episodes. Their provenance and limited checks are recorded in
`docs/SSH_LAB_SAMPLE_2026-11-17.md`,
`docs/SSH_LAB_BENIGN_SAMPLES_2026-11-17.md`, and
`docs/SSH_RULES_BASELINE_2026-11-17.md`, with newer pairs in the
`docs/SSH_LAB_RUN0*.md` records. All registered cases now have reported
second reviews; the paired 24 November group has a disclosed pre-commit
replay deviation. Further samples will remain offline
replays; they do not require Wazuh, Zeek, Docker, a database, or ML.

## Obtain one small sample

1. Use an authorised, isolated Linux lab. Save a complete SSH authentication
   interval, including events that do not match the rule. Record the source
   format (`auth.log` or a journal export) and how it was collected.
2. Keep the original log outside Git. Prepare a sanitised copy for the project.
   Replace usernames, hostnames, and IP addresses consistently so that
   same-user and same-host relationships survive. Preserve timestamps, event
   order, authentication outcomes, and line numbers in the sanitised copy.
3. Record the manifest below before replay. Syslog lines may omit the year and
   timezone; obtain these from the lab configuration rather than guessing.
   If the interval crosses a year boundary or a UTC-offset change, split it
   into separate samples or provide timestamp metadata for each line.
4. Record a SHA-256 hash of the sanitised file so later runs use the same
   observations. Versioned `.log` files use LF line endings via
   `.gitattributes` so their hashes remain stable across Git checkouts. Do
   not use rule findings as scenario labels.

| Manifest field | Record |
|---|---|
| `sample_id` | Stable ID for the sanitised file |
| `source_format` | Exact Linux log/export format |
| `lab_authorisation` | Who approved use of this lab sample |
| `capture_start_utc`, `capture_end_utc` | Complete capture interval |
| `year`, `utc_offset` | Values supplied to offline replay |
| `host_mapping` | How lab hosts were replaced consistently |
| `identity_mapping` | How users and IPs were replaced consistently |
| `sanitised_sha256` | Hash of the file used for tests |
| `scenario_record` | Separate source of episode labels |

## Label complete episodes independently

For each controlled lab action, record an episode ID, UTC start and end,
sanitised host and account, label (`benign`, `benign_unusual`,
`simulated_attack`, or `uncertain`),
the action or observation supporting that label, and reviewer. Record the
scenario before inspecting rule output. `benign_unusual` is a benign episode
that could resemble suspicious behavior. Keep labels in a separate file; do not
insert them into SSH events or parser output. An uncertain episode remains
uncertain rather than being counted as a negative example.

Example label-record header:

```csv
episode_id,start_utc,end_utc,host,user,label,label_basis,reviewer
```

Include at least one normal but unusual episode, such as deliberate password
typos followed by a valid login. Keep the whole episode together when later
splitting data for evaluation.

## Acceptance check when the sample arrives

- Run `replay_ssh.py` on the sanitised file with explicit year and UTC offset.
  Its `line_count` must equal `event_count` plus the number of
  `skipped_raw_refs`; inspect skipped line types and document any parser change.
- Verify every finding's `evidence_event_ids` resolves to a line in the same
  sanitised file. Check that usernames, hosts, and UTC times match the lines.
- Replay the existing synthetic files and run the README test command after
  adapting the parser. Keep labels separate from the detector input.
- Treat one small sample as a format and traceability check, not as a
  real-world precision or recall estimate.

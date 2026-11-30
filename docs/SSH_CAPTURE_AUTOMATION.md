# Capture a pre-registered SSH group in Kali

`capture_ssh_lab.py` automates the controlled localhost SSH action and raw
journal export inside an authorised Linux/Kali VM. It requires Python 3,
OpenSSH client/server, `sudo`, `systemctl`, and `journalctl`; it installs
nothing. Copy it and `split_policy.py` into the same directory in Kali.

Prepare a UTF-8 JSON plan before capture. Give each group the next date-based
sequential ID and calculate its split with `python3 split_policy.py <group_id>`.
The two explicitly predeclared held-out challenge groups in
`HELDOUT_FOUR_GROUP_PLAN_2026-11-30.md` instead use the sequential
`ssh-holdout-YYYYMMDD-runNN` names recorded there. This exception is fixed
before capture and must not be used to reassign an existing group.
Record the operator's scenario label and basis before opening a rule result.
For example, replace every value below with the actual next group, date,
accounts, aliases, and action records:

```json
{
  "schema_version": 1,
  "group_id": "ssh-YYYYMMDD-runNN",
  "split": "development",
  "prepared_at_utc": "YYYY-MM-DDTHH:MM:SSZ",
  "host_alias": "lab-host-02",
  "episodes": [
    {
      "episode_id": "unique_episode_id",
      "user": "kali",
      "user_alias": "labuser",
      "wrong_passwords": 1,
      "label": "benign",
      "action_note": "Authorised laboratory user, one deliberate typo"
    }
  ]
}
```

Commit the completed plan and current rule/parser hashes before capture. A
dry run validates the plan and split without opening SSH or writing files:

```sh
python3 capture_ssh_lab.py --plan plan.json --dry-run
```

Then run inside Kali at its own console. This command starts the guest's SSH
service only if needed and stops it afterward if it started it. It prompts
for the sudo password and each planned account's SSH password without saving
them or placing them in process arguments:

```sh
python3 capture_ssh_lab.py --plan plan.json --start-ssh
```

The fixed target is `127.0.0.1`. Each wrong attempt uses one generated invalid
password in a separate connection, followed by one successful password login.
The runner caps wrong attempts at five per episode and waits at least 301
seconds between episodes in the same group. For the next group, pass
`--previous-receipt ~/ssh-capture-raw/<previous-group>/capture.json` to
enforce the cross-group gap. If the previous group was captured by another
method, verify that gap separately. The plan date must equal the guest's local
date. Never put a password in the plan.

Each action must finish within 240 seconds on the same guest local date and
UTC offset. A longer or date-crossing action is retained as raw evidence with
`needs_review` and must not enter the evaluation register as a valid episode.

By default, output goes to `~/ssh-capture-raw/<group_id>/`, outside Git. The
runner rejects raw output inside a Git repository. The capture directory
contains the plan copy, raw journal files, pseudonymised copies, and
`capture.json` with times, event counts, hashes, command exit codes, and a
status for every completed action. The script verifies that reverse
substitution reproduces each raw file and retains raw evidence if an action
or count needs review. It never runs the detector, chooses a label from a
finding, changes a split, or marks a review as complete.

Inspect the receipt and source interval, copy only approved sanitised logs
into `tests/fixtures/`, register complete episode bounds and the original
scenario labels, and request the independent second review. Keep raw files
outside Git. Freeze candidates before opening a held-out group's rule, ML,
or hybrid results.

If a registration commit must precede the first detector replay, commit the
new source, bounds, split and labels before running the full unit-test suite:
`tests/test_evaluate_rules.py` invokes the detector on every registered
episode. A test run therefore counts as a replay even if its assertion fails
before printing findings.

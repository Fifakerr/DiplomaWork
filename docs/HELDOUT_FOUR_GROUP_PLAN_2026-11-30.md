# Four prospectively declared laboratory challenge groups

Prepared and committed before any of these groups was captured or scored.
The detector baseline is Git commit `c776034f24070ea3086c6994518a6c333168b498`;
exact code hashes are in `plans/heldout_freeze_2026-11-30.json`. The four
group plans in `plans/` fix the action order, operator intent, construction
labels, and counts. No held-out source or detector output was used to choose
these scenarios. Earlier development and validation data remain unchanged.

These are **purpose-built, single-VM challenge groups**, not a random sample
of SOC traffic. The `held_out_test` split means they are excluded from fitting
and tuning; it does not make any resulting rate an unbiased operational
accuracy estimate. SSH and network are separate modalities and must be
reported separately. The SSH rule uses three password failures followed by
success for the same user and host within five minutes. The network rule uses
eight distinct destination ports for the same endpoint pair within 30 seconds.
These values remain frozen.

| Group | Planned cases | Intent mix |
|---|---|---|
| `ssh-holdout-20261130-run01` | H01-A..E | 0/1 authorised errors; 3 authorised errors; 2/3 simulated unauthorised guesses |
| `ssh-holdout-20261130-run02` | H02-A..E | 1/2/4 authorised errors; 3/4 simulated unauthorised guesses |
| `network-holdout-20261130-run01` | NH01-A..E | authorised service traffic; authorised 6/9-port inventories; simulated unauthorised 6/9-port sweeps |
| `network-holdout-20261130-run02` | NH02-A..E | authorised service traffic; authorised slow 10-port and medium 7-port inventories; simulated unauthorised medium 7-port and slow 10-port sweeps |

The two SSH plans require 9 and 14 failed password events, respectively,
and one successful password event in each of the ten episodes. The two network
plans require 48 and 56 TCP connection rows, respectively, for 104 total.

The authorisation context is an operator construction record. A journal or
Zeek row can corroborate the action but cannot prove whether it was
authorised. Consequently each reviewer packet must include source rows and
the operator record, while hiding the construction labels and all detector
outputs. Review must be recorded independently before the first held-out
score. If a reviewer disagrees or an action is incomplete, mark the episode
uncertain and exclude it from labelled metrics; retain the original source.

## Capture and source freeze

The host added two temporary VirtualBox shared folders to the running Kali
VM: `DiplomaProject` (read-only, backed by `V:/DIPLOMA`) and `DiplomaInbox`
(writable, backed by ignored `V:/DIPLOMA/lab_inbox`). After confirming their
guest mount points, the paired runners need only two live capture commands:

```sh
sudo python3 -B /media/sf_DiplomaProject/capture_network_holdout_pair.py
python3 -B /media/sf_DiplomaProject/capture_ssh_holdout_pair.py
```

The SSH runner asks once for the Kali sudo password and once for the SSH
password, holds both in memory for the two groups, and writes neither to a
file nor to process arguments. The network command uses Kali's `sudo` prompt.
The SSH pair needs roughly 46 minutes because its ten episodes are separated
by nine mandatory gaps of at least 301 seconds. Keep the guest on during the
run and do not start unrelated SSH activity. After each pair, copy its two
group directories from `/home/kali/network-capture-raw/` or
`/home/kali/ssh-capture-raw/` to `/media/sf_DiplomaInbox/`; the host source
files then reside on V: outside Git.

1. Run each plan's dry run. Keep both raw and sanitised SSH journals and the
   raw network PCAP and receipts under `V:/DIPLOMA/lab_inbox/`, which Git
   ignores. `capture_ssh_lab.py` writes to the guest first and retains one
   journal per episode. It waits at least 301 seconds between SSH episodes,
   including across groups through `--previous-receipt`. Each wrong password
   is a separate connection, followed by a password-only success.
2. `capture_network_holdout.py` captures TCP on the guest `lo` interface with
   `tcpdump` while generating only `127.0.0.1` traffic. It waits at least 35
   seconds between episodes and between groups. Store both continuous PCAPs
   and receipts, including SHA-256, outside Git. The two group IDs use the
   guest's UTC capture date, 30 November 2026.
3. Replay each PCAP offline through the already installed Zeek if available;
   record the exact version and command. Audit every source row and action
   interval. Copy only pseudonymised SSH logs and approved Zeek JSONL sources
   into `tests/fixtures/`. Register label-free bounds and separate
   construction labels. Commit those sources and reviewer-only packets before
   any held-out rule, feature, ML, or hybrid replay.
4. Send each reviewer only the packet with the operator records and source
   rows. Record returned labels, basis, reviewer ID, and UTC completion time.
   The project does not claim to verify the reviewer's identity or packet
   isolation beyond the user's account of forwarding.
5. Verify the frozen code hashes. Evaluate each complete, reviewed group once
   with the same case units for all compared detectors. Report the confusion
   counts, exclusions, disagreements and evidence references by modality.
   Do not refit, retune, or reassign groups after viewing results.

## Capture acceptance checks

- Every group has exactly five unique cases and a complete receipt. The
  plan and capture script hashes match the committed versions.
- Each SSH receipt records the planned number of `Failed password` rows and
  exactly one `Accepted password` row for the same account and localhost.
  Sanitisation is reversible against the retained raw journal, and no raw
  journal or password enters Git.
- Each network PCAP has a hash and zero kernel drops. Zeek yields exactly
  the planned number of attributable TCP rows, states and destination ports;
  there are no unassigned rows. A failed or partial capture is diagnostic,
  never silently included in the held-out set.
- Review packets contain the records needed to assess intent but no
  construction label, rule result, feature vector, or ML score. No final
  performance rate is reported until independent review is complete.

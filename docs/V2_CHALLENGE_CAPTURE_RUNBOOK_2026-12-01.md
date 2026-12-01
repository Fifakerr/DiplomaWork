# Capture and review runbook for the frozen v2 challenge

The plans, lab schedule, 29 exact hashes, and one-time evaluator were
committed before capture. This runbook is operational guidance; it does not
change the declared actions. Use the running Kali clone
`kali-expanded-60gb` with `DiplomaProject` (read-only, V:/DIPLOMA) and
`DiplomaInbox` (writable, V:/DIPLOMA/lab_inbox). All activity is on loopback.
Raw journals and PCAP remain in ignored `lab_inbox/` and the guest's home,
outside Git.

## Preflight in Kali

```sh
date -u '+%Y-%m-%d %H:%M:%S UTC'
test -f /media/sf_DiplomaProject/plans/ssh-holdout-20261201-run01.json
test -d /media/sf_DiplomaInbox
command -v tcpdump
```

The guest UTC date must be **2026-12-01**. Stop if it differs or a mount is
missing. The network approval interval is 14:00–18:00 UTC on 1 December.
Run the network group only inside that interval; the SSH group can run
earlier on the same UTC date. Do not create unrelated SSH or loopback TCP
activity during either capture.

## Capture

The SSH command needs roughly 21 minutes because five episodes have four
gaps of at least 301 seconds. It prompts for Kali sudo and SSH passwords in
the guest; neither is placed in a command argument or file.

```sh
python3 -B /media/sf_DiplomaProject/capture_ssh_lab.py \
  --plan /media/sf_DiplomaProject/plans/ssh-holdout-20261201-run01.json \
  --output-dir /home/kali/ssh-capture-raw --start-ssh
cp -a /home/kali/ssh-capture-raw/ssh-holdout-20261201-run01 /media/sf_DiplomaInbox/
```

Run the network group with root privileges for local `tcpdump` only:

```sh
sudo python3 -B /media/sf_DiplomaProject/capture_network_holdout.py \
  --plan /media/sf_DiplomaProject/plans/network-holdout-20261201-run01.json \
  --output-root /home/kali/network-capture-raw --owner kali
cp -a /home/kali/network-capture-raw/network-holdout-20261201-run01 /media/sf_DiplomaInbox/
```

Each output directory must be new. If a capture is partial or a receipt says
`needs_review`, retain it as diagnostic evidence and stop; do not overwrite
or silently retry with the same group ID.

## Zeek source extraction and host audit

In Kali, use the already extracted offline Zeek 9.0.1:

```sh
python3 -B /media/sf_DiplomaProject/replay_heldout_network_zeek.py \
  --group network-holdout-20261201-run01
```

The script reads only the PCAP and writes `zeek-conn.raw.jsonl` alongside
the retained raw group. On Windows, first run the two audit commands without
`--write`; only if both show five complete cases and 58 network rows, run
them again with `--write`. The network packet includes the pre-capture
laboratory schedule but no construction labels or detector outputs.

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B ingest_heldout_ssh.py --date 20261201 --run 1
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B ingest_heldout_network.py --date 20261201 --run 1 --zeek-jsonl lab_inbox/network-holdout-20261201-run01/zeek-conn.raw.jsonl --approval-schedule plans/approved_network_activity_2026-12-01.json
```

Commit the audited, pseudonymised sources, label-free manifests, separate
construction labels, and reviewer-only packets **before any v2 held-out
rule, feature, ML, or context replay**. Send only those packets and the
review cover to the colleague; request case label, factual basis,
reviewer ID, and completion UTC for all ten cases. Record any uncertainty
or review disagreement. Only after that response is committed should the
frozen `evaluate_v2_challenge_once.py` command be run exactly once.

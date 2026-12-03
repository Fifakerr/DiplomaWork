# v3 development capture registration — 3 December 2026

**Status:** registered before capture. This is an action plan, not evidence
that the actions happened or that a detector passed. The freeze manifest is
[`plans/v3_dev_precapture_freeze_2026-12-03.json`](../plans/v3_dev_precapture_freeze_2026-12-03.json).
It binds the exact plans, laboratory schedules, new capture runners, and
imported frozen capture helpers by SHA-256. The registration contains no
detector scores. The old opened held-out and v2 challenge groups remain
excluded from v3 fitting and candidate selection.

## Groups and actions

Four **development** groups are registered for 3 December. Every group has
five complete episodes. SSH episodes use separate password-only loopback
connections for each failure and one success. Each SSH case has an absolute
90-second UTC slot; starts are seven minutes apart, leaving a clear gap
greater than 301 seconds. Kali's local date must also be 3 December.

| Group | UTC slots | Declared cases |
| --- | --- | --- |
| `ssh-20261203-run01` | 13:00–13:29:30 | `V3SD1-A` zero failures, authorised; B two authorised; C three authorised; D two simulated; E three simulated. |
| `ssh-20261203-run02` | 13:35–14:04:30 | `V3SD2-A` one failure, authorised; B four authorised; C four simulated; D two authorised; E two simulated. |

The exact action notes and start/end times are in the two SSH plan and slot
JSON files. These are construction intent labels, not facts inferred from
sshd. The source files must later confirm the intended event counts. No
claim of attack authorisation can be inferred from the password log.

Network captures use only `127.0.0.1` and temporary listeners; all other
ports are predeclared closed-loopback targets. There are at least 35 seconds
between slots. The network plans separate **observable behavior** from
**operator intent**: scheduled and simulated rejected-port sweeps both have
`behavior_label: port_sweep`. The intent labels never enter the capture
runner's action choice or the runtime detector input.

| Group | UTC slots | Declared cases |
| --- | --- | --- |
| `network-dev-20261203-run01` | 14:25–14:34 | A 30 ordinary connections to two services; B/C matched fast six-port authorised/simulated sweeps; D/E matched medium seven-port authorised/simulated sweeps. |
| `network-dev-20261203-run02` | 14:36–14:45 | A mixed 24 accepted and six rejected connections; B/C matched slow nine-port authorised/simulated sweeps; D/E matched fast eight-port authorised/simulated sweeps. |

The exact port ranges, delays, labels, and action notes are in the two
network JSON plans. Fast is 0.08 seconds between attempts, medium 2.5
seconds, and slow 4.0 seconds. Exact port numbers identify the actions and
context scope; they must not be used as model features or label proxies.

## Laboratory context

The [SSH schedule](../plans/v3_ssh_lab_schedule_2026-12-03.json) covers only
four authorised two/three/four-error exercises, with one 90-second interval
per case, exact `lab-v3` host, `labuser`, loopback origin, and a failure bound.
The [network schedule](../plans/v3_network_lab_schedule_2026-12-03.json)
covers only the four authorised inventories, with one-minute UTC intervals
and exact port ranges. Neither schedule covers a simulated action. These
project-authored records are not organisational approvals or independent
evidence of actor identity. Their source references and times must remain
visible in analyst triage; they do not rewrite detector results.

## Capture and audit gates

1. Commit this document, the plans, schedules, runners, tests, and freeze
   manifest before the first action. Run `python3 -B capture_ssh_v3.py
   --plan plans/ssh-20261203-run01.json --slots
   plans/ssh-20261203-run01.slots.json --start-ssh` in Kali from the shared
   project directory; repeat for `run02`. Run `sudo python3 -B
   capture_network_v3.py --plan plans/network-dev-20261203-run01.json` and
   then `run02`. The commands write raw captures under `/home/kali`, outside
   Git. Passwords are entered only at prompts in Kali and never stored in
   plans or receipts.
2. Each receipt must match the registered plan and runner hashes, report
   every declared case complete, and record source hashes. SSH raw and
   sanitised logs must agree on event counts, journal stability, host/user
   aliases, and source-line order. Network PCAP must have zero unexplained
   packet loss, only loopback endpoints, and the expected attempt counts.
   An expired slot aborts the run; it is not silently rescheduled.
   After copying all four raw group directories to the ignored `lab_inbox`,
   run `python -B audit_v3_development_capture.py` on Windows. It checks
   the freeze, receipt identities, event/connection counts, raw and
   sanitised hashes, PCAP hashes, and zero reported kernel drops. It does
   not score a detector or read labels from a review packet.
3. Copy raw evidence to ignored host storage. Before any detector replay,
   run `python3 -B /media/sf_DiplomaProject/extract_v3_network_zeek.py`
   inside Kali to obtain source-only Zeek JSONL from the two PCAPs. Then
   run `python -B prepare_v3_development_sources.py --write` on Windows.
   Commit pseudonymised source snapshots and label-free manifests with their
   source hashes, keeping construction labels in separate files. Send the
   independent reviewer only source and operator records, without detector
   results or example labels. Record the reviewer's actual completion time.

The two **validation** groups per modality remain a later capture gate and
will receive separate, prospective IDs, action plans, schedule records, and
code hashes before their actions. They must occur after development capture
and candidate-set registration. The final test remains a separate later gate.
The current ten development cases per modality support engineering checks,
not an operational accuracy estimate.

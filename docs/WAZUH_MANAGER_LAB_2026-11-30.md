# Isolated Wazuh manager lab — 30 November 2026

## Scope and installation

An isolated VirtualBox VM named `diploma-wazuh-manager` runs Ubuntu Server
24.04.5 LTS from the [official Ubuntu cloud OVA](https://cloud-images.ubuntu.com/releases/noble/release/).
The OVA was verified against Ubuntu's `SHA256SUMS`:
`ce599f89777c6eaa1a3156698f004b7938dcc16680132d5f10da1269770e74a2`.
The VM and its supporting files are under `D:\DiplomaWazuhManager`, outside
Git. The virtual disk is dynamically allocated with a 40 GiB capacity; the VM
has two vCPUs and 2048 MiB RAM. The guest reported about 37 GiB free on `/`
before Wazuh installation and 34 GiB after installation and startup. The
volume holding `/var/ossec` therefore exceeded the [Wazuh first-start
requirement of 20 GiB free](https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html).

Only `wazuh-manager` version `4.14.11-1` was installed from Wazuh's signed
APT repository, following the [manager package installation
instructions](https://documentation.wazuh.com/current/installation-guide/wazuh-server/step-by-step.html).
Filebeat, the Wazuh indexer, and the Wazuh dashboard were not installed.
The VM uses NAT; host SSH access is limited to `127.0.0.1:2223` and a dedicated
key at `D:\DiplomaWazuhManager\secrets\wazuh_vm_ed25519`. No password login was
configured for the guest account.

The manager's default configuration enables indexer integration and
vulnerability detection. Both were disabled in `/var/ossec/etc/ossec.conf`
because the lab has no indexer; the original is backed up as
`/var/ossec/etc/ossec.conf.before_manager_only`. The stock systemd unit allows
45 seconds for startup, which expired on this host. A drop-in at
`/etc/systemd/system/wazuh-manager.service.d/timeout.conf` raises the startup
timeout to 240 seconds. A subsequent start reached `active` and the analysis
and logtest processes ran. The manager log still contains inventory indexer
connector warnings. These are a limitation of this manager-only setup and
are not evidence of a working indexer integration.

## Initial two-fixture smoke test

The two repository fixtures below were sent byte for byte to
`/var/ossec/bin/wazuh-logtest` in separate sessions, using
`D:\DiplomaWazuhManager\replay_ssh_wazuh.py`. Full logtest output stays under
`D:\DiplomaWazuhManager\logtest-*.txt` and is not an evaluation label or a
persisted alert stream. Wazuh decoded the `sshd-session` source lines without
rewriting their program names. Its [logtest tool](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html)
uses the manager's decoders and rules but tests input within its own session.

| Repository fixture | Source lines | Wazuh rule IDs in source order |
| --- | ---: | --- |
| `tests/fixtures/lab_ssh_one_failure_2026-11-17.log` | 5 | `5503, 5760, 5722, 5715, 5501` |
| `tests/fixtures/lab_ssh_2026-11-17.log` | 10 | `5503, 5760, 5557, 5760, 5557, 5760, 5722, 2502, 5715, 5501` |

Here `5760` is an SSH authentication failure and `5715` is an SSH
authentication success. Rule `2502` matched the source's PAM summary of
additional missed passwords; it is not a finding that the later successful
login followed three failures. Wazuh also reports failure and success events
for the single-error episode. The default Wazuh outputs therefore cannot be
read as the pass/fail result of this project's compound SSH rule. That Python
rule requires at least **three password failures within the preceding five
minutes for the same user and host**, followed by a successful login, and
retains references to all contributing events. Scenario authorization labels
remain separate from either detector's output.

## Complete registered SSH baseline

The later `capture_wazuh_ssh.py` replay sent all **15 registered SSH log
fixtures** to Wazuh 4.14.11. It opens a separate logtest session for each
episode and checks every returned `full event` against the original source
line. Its committed, label-free output is
`demo/wazuh_ssh_baseline/logtest_snapshot.json`. Complete CLI output for each
episode is kept locally in `D:\DiplomaWazuhManager\logtest_all`. The snapshot
records Wazuh version, source SHA-256, source-line references, decoder, rule,
level, and whether logtest said an alert would be generated. The capture
script does not read scenario labels or Python results.

`compare_wazuh_ssh.py` joins that snapshot with the existing Python findings
and independently reviewed episode labels in a **separate evaluation
artifact**: `demo/wazuh_ssh_baseline/comparison.json` and
`demo/wazuh_ssh_baseline/report.html`. The report links each result to its
source line. It does not feed Wazuh output back into the Python rule, ML model,
or fusion policy.

`unified_offline_dashboard.py` also reads the label-free snapshot. Its SSH
rows show Wazuh's per-line results beside the existing rule, ML, and fusion
outputs; network rows state that Wazuh output is unavailable. The common
analyst view does not load the separate evaluation labels.

Across these selected episodes, logtest reported **116 per-line alerts**,
including **two level-10** alerts from rule `2502`: one in the simulated
three-error episode and one in an authorised three-error episode. Neither Wazuh's native
SSH brute-force rule `5712` nor `5720` fired. The Python compound rule has
**three false alarms and three misses** against the agreed scenario labels:
the synthetic three-typo/two-error pair and the controlled `run01` and
`run03` three-error/two-error pairs. The selected samples contain no held-out
test group and cannot support an operational accuracy claim. A generic Wazuh
alert is not a binary attack decision for an episode, so the report does not
compute Wazuh false-positive or false-negative rates.

To repeat the full capture while the manager VM is running, use PowerShell
from the project root:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B capture_wazuh_ssh.py --ssh-key 'D:\DiplomaWazuhManager\secrets\wazuh_vm_ed25519' --known-hosts 'D:\DiplomaWazuhManager\secrets\known_hosts' --raw-dir 'D:\DiplomaWazuhManager\logtest_all'
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B compare_wazuh_ssh.py
```

The second command renders the committed comparison **offline**; it does not
require the VM. Logtest evaluates the lines within test sessions, not as paced
live ingestion. Its per-line output must not be treated as a replay of the
Python rule's five-minute event-time window.

## Local operation

Start the VM only when Kali is off; the host has 8 GiB physical RAM. From
PowerShell:

```powershell
& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' startvm 'diploma-wazuh-manager' --type headless
& ssh.exe -i 'D:\DiplomaWazuhManager\secrets\wazuh_vm_ed25519' -p 2223 -o UserKnownHostsFile='D:\DiplomaWazuhManager\secrets\known_hosts' ubuntu@127.0.0.1 'systemctl is-active wazuh-manager; df -h /var/ossec'
& 'C:\Users\emilp\AppData\Local\Python\pythoncore-3.14-64\python.exe' 'D:\DiplomaWazuhManager\replay_ssh_wazuh.py'
& ssh.exe -i 'D:\DiplomaWazuhManager\secrets\wazuh_vm_ed25519' -p 2223 -o UserKnownHostsFile='D:\DiplomaWazuhManager\secrets\known_hosts' ubuntu@127.0.0.1 'sudo poweroff'
```

This is an optional local baseline for comparison. The offline prototype,
its tests, and its reviewed episode register do not require this VM.

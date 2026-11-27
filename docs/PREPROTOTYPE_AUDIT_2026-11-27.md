# Pre-prototype audit: October and November gates

This is an implementation audit of the supplied handoff and
`docs/ROADMAP.md`, not a claim that every proposed service exists. On
27 November 2026 the user confirmed there are no additional supervisor
requirements for the first prototype beyond the roadmap and architecture.
The three-person ownership table is a plan; this audit does not assign
unverified work to individual students.

| Earlier requirement | Verified state | Remaining constraint or fallback |
|---|---|---|
| Exact approved title and two use cases | Preserved in handoff, README, roadmap and architecture | Network detection remains a later case in the same framework |
| Hardware and isolated lab | Windows host has 8 GB RAM; Kali VM has 4 GB RAM, 8 vCPUs and 21 GB guest free space | VM configuration/snapshot was moved from C: to `V:\VirtualBox VMs\kali`; the base VDI was already on D: |
| Authorised SSH telemetry | Thirteen sanitised Kali episodes and two synthetic counterexamples; original lab evidence outside Git | One VM and repeated controlled actions limit external validity |
| Network telemetry | 56,408-byte loopback PCAP and six Zeek 9.0.1 `conn.log` rows; six journal↔PCAP↔Zeek links | No independent network attack/benign evaluation set yet |
| Traceable rule baseline | Python rule: at least three same-user/host failures in five minutes before success, with source line IDs; tests reproduce it | Wazuh rule equivalence is unverified |
| Independent labels and splits | Fifteen episode records, all second reviews agree with initial labels as reported by the user; 11 development, 4 validation, no held-out | Reviewer identity/access was not independently verified; one validation group has a disclosed ordering deviation |
| Separate raw events and alerts | Parser retains parsed non-alert events and skipped-line references; labels are separate | Future Wazuh ingestion must supply non-alert events to ML independently of its alert stream |
| Data contracts | `docs/TELEMETRY_CONTRACTS.md` defines event, detector and hybrid result shapes | Adapters and runtime checks are implemented with the first end-to-end slice |
| Wazuh baseline | No Wazuh manager, indexer or dashboard is installed; no Wazuh rule result is claimed | Use the versioned local rule adapter for the first offline prototype; later validate against Wazuh Logtest on a supported host |

The Wazuh all-in-one [quickstart](https://documentation.wazuh.com/current/quickstart.html)
recommends 8 GiB RAM and 50 GB storage for 1–25 agents; this host has 8 GB
total RAM. The [server guide](https://documentation.wazuh.com/current/installation-guide/wazuh-server/index.html)
requires at least 20 GB free on the manager volume for first-start database
unpacking and lists supported operating systems; Kali is not listed. The
guest has only 21 GB free. Installing the manager in this Kali VM would leave
inadequate space and an unsupported OS combination. The portable Zeek replay
needed no system package change. The fallback does not satisfy a Wazuh
integration claim; it keeps the first authentication prototype feasible and
reproducible while that infrastructure gap remains explicit.

The LogHub sample is a format check without episode labels; AIT-LDS V2.1 did
not supply direct password-failure/success episodes in the inspected archive;
the inspected CSE-CIC-IDS2018 SSH slice is a separate network candidate.
See `docs/SSH_EXTERNAL_DATA_AUDIT_2026-11-22.md` and
`docs/CSE_CIC_IDS2018_SSH_FEASIBILITY_2026-11-22.md`. None was quietly
added to the SSH label register.

## Later storage change on 27 November

After this audit, an independent current-state clone of Kali was placed on
V: and given a 60 GiB virtual disk. A separate 20 GiB ext4 data partition
was mounted in the clone and verified after reboot. The original VM remains
unchanged. See `KALI_STORAGE_EXPANSION_2026-11-27.md` for the exact layout.
The host RAM and Wazuh operating-system limitations above still apply.

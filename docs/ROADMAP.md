# Project roadmap | October 2026 – June 2027
**Development and Evaluation of a Hybrid AI/ML-Based Cyber Threat Detection Framework for SOC Operations**

Three-person plan. Dates are targets, not evidence of completed work. R1 = infrastructure and rules; R2 = ML and evaluation; R3 = application and integration.

| Month | Work | Acceptance gate | Primary ownership |
|---|---|---|---|
| Oct 2026 | Scope the two use cases; check hardware, available telemetry, rights, label sources and supervisor requirements; agree contracts and architecture. | Sample authentication and network data are obtainable; gaps and fallbacks are recorded. | All; R1 for feasibility |
| Nov 2026 | Establish source control and a repeatable SSH rules-only test; then connect the isolated lab, Wazuh, and a Zeek sample. Separate raw events from matched alerts; define labels and splits. | Trace events to their origin; independently reproduce the baseline rule results. | R1 + R3; R2 checks features and labels |
| Dec 2026 | Train first authentication candidate, implement simple fusion, display the result and save preliminary evaluation. | **31 Dec: first end-to-end authentication prototype** and usable network sample. | R2 + R3; R1 verifies replay |
| Jan 2027 | Build network window features, baseline rules and a network model; include benign heavy traffic. | Network rules and ML can be evaluated independently on the same units. | R1 + R2; R3 integrates |
| Feb 2027 | Integrate both cases; compare simple OR fusion with a contextual policy; add priority, evidence links, explanations and analyst review. | One application displays detector outputs and versions for both cases. | R2 + R3; R1 validates context |
| Mar 2027 | Tune on validation only; integration/regression tests, preliminary metrics, thesis methods. | **31 Mar: integrated framework, frozen candidates and final protocol**; final test untouched. | All; R2 leads evaluation |
| Apr 2027 | Run held-out experiments per case; analyse errors and latency. Finish thesis draft, deployment instructions and SOC adoption strategy. | **30 Apr: internal readiness target** — results, release candidate, repeatable demo and complete draft. | All |
| May 2027 | Supervisor review, clean installation, presentation, rehearsal, submission and defence if scheduled. | Another member can install and demonstrate the project from the guide. | All |
| Jun 2027 | Defence if scheduled; permitted corrections; archive scripts, releasable data, model/rule versions, and instructions. | **30 Jun: handover complete.** The university determines the actual defence date. | All; R3 packages |

Calendar caveat: the supplied MOK undergraduate calendar listed reviews on 1–5 March, 5–9 April and 4–6 May 2027, and final attestation on 17 May–11 June. Its applicability to AITU was not confirmed. Do not treat those dates as official team deadlines.

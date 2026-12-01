# Proposed logical architecture
**Development and Evaluation of a Hybrid AI/ML-Based Cyber Threat Detection Framework for SOC Operations**

```mermaid
flowchart TD
  S[Linux SSH events] --> W[Wazuh collection and rules]
  N[Authorised network capture] --> Z[Zeek connection telemetry]
  Z --> W
  W -->|All selected events, including non-alerts| E[Normalise and build case-specific windows]
  W -->|Rule alerts| R[Rule-result adapter]
  E --> A[Authentication ML pipeline]
  E --> B[Network ML pipeline]
  A --> H[Hybrid Detection Engine]
  B --> H
  R --> H
  C[Versioned context and policy] --> H
  H --> D[(Findings, evidence, versions: PostgreSQL)]
  D <--> API[FastAPI]
  API <--> UI[Analyst dashboard and reviewed feedback]
  E -. Versioned snapshots .-> O[Offline datasets and independent scenario labels]
  D -. Curated reviews .-> O
  O --> T[Train and validate by case]
  T --> G[Approval gate and model registry]
  G -. Approved pipeline .-> A
  G -. Approved pipeline .-> B
  O -. Held-out episodes .-> V[Final comparison: rules vs ML vs hybrid]
  T -. Frozen candidates .-> V
```

**Runtime.** Wazuh evaluates rules once. The event adapter retains normal and alerting observations and raw references. Map rule and ML outputs to a common observation or episode; explicitly distinguish no match, unavailable output and late data. Record event and ingestion times. Do not invent missing identities. The framework presents evidence and review priority rather than automatically blocking activity.

**AI.** Use separate feature schemas, transformations and models for authentication and network observations. Select candidates based on labels and validation data. No LLM is required. The hybrid module preserves disagreements and mandatory rules; a priority score is not an attack probability.

**Offline.** Ground truth comes from documented scenarios or approved labels, not rule outputs. Hold out complete episodes; fit on training data, tune on validation, lock rule/model/policy versions, and evaluate once on the final test set. Feedback alone cannot retrain or deploy a model. Preserve release approvals and rollback versions.

**Interfaces.** Event: ID, case, source, event/ingest time, optional entity, raw reference, schema version. Detector result: observation ID, window, detector/version, score type, status and evidence IDs. Hybrid finding: finding ID, both detector references, policy version, priority and reasons. Analyst review: finding ID, decision, timestamp and reviewer; keep separate from verified labels.

**Deployment boundary.** This diagram is logical, not a claim of existing code or installed services. Start with synthetic SSH records and a small rule test; add actual telemetry, ML and application services incrementally. Use an authorised lab, minimise personal data, and verify resource requirements before selecting hosts.

**Current offline interface (30 November 2026).** `unified_offline_dashboard.py`
renders a single local HTML page from committed SSH and network detector
snapshots plus the label-free Wazuh SSH logtest snapshot. It verifies source
hashes and shows source-line evidence without loading scenario labels. Wazuh
alerts are displayed for original SSH lines and marked unavailable for network;
they are not converted into episode-level attack decisions or fused with ML.
SSH has its existing OR fusion result; network shows the rule and ML candidate
independently. This page is a read-only
demonstration, not the API, database, analyst feedback workflow, or network
fusion shown in the proposed diagram.

**Frozen challenge interface (1 December 2026).**
`v2_challenge_dashboard.py` renders a separate label-free HTML page for the
five SSH and five network laboratory challenge cases. It displays frozen
v1/v2 SSH detector and OR results, network rule/ML and laboratory schedule
context, and verified source-line evidence. It reads the committed
`findings.json` snapshot and source fixtures, not reviewer labels or the
comparison artifact. The schedule is project-authored, and the page has no
live ingestion or analyst feedback storage.

# Demonstrating the frozen v2 challenge

This is a self-contained HTML view of the ten selected laboratory cases
captured on 1 December 2026. It reads
`demo/v2_challenge_2026-12-01/findings.json`, the two label-free source
manifests, the pre-capture laboratory schedule, and committed SSH/Zeek
source fixtures. It verifies source SHA-256 hashes, case coverage, detector
evidence references, network Zeek UIDs, and the schedule hash before writing
the page. It reads neither the reviewer fixture nor `comparison.json` and
does not recompute detector decisions.

## One-command regeneration

From `V:/DIPLOMA` in Windows PowerShell:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B v2_challenge_dashboard.py
```

Open [`report.html`](../demo/v2_challenge_2026-12-01/report.html) locally.
The [preview](../demo/v2_challenge_2026-12-01/preview.png) shows the
unfiltered first screen. The page needs no running VM, service, database,
or network connection. Case type and search controls filter the table and
detail cards. Evidence links jump to the original verified source lines;
each result card preserves detector or policy versions. ML numbers are
uncalibrated candidate scores.

## Five-minute walkthrough

1. Start with the ten-case table. Five SSH rows compare v1 and v2 rule, ML,
   and OR outcomes; five network rows show rule, ML, and context separately.
   The page deliberately omits reviewer labels and evaluation metrics.
2. Open S2-B. The original features count zero preceding password failures
   because the failure and success share a timestamp second. The v2 source
   order counts one. Both versions stay below the frozen three-failure
   threshold. Click the evidence references to inspect the journal lines.
3. Compare S2-C and S2-D. Both have three preceding failures and both trigger
   SSH findings. S2-E has two preceding failures and no finding. To discuss
   which outcomes are false or missed alerts, open the **separate**
   [evaluation report](V2_CHALLENGE_RESULT_2026-12-01.md) after showing the
   label-free page. Authentication telemetry alone cannot establish intent.
4. Filter to Network. N2-B and N2-C have rule matches but are recorded as
   expected scheduled activity, with `CTX-V2-FAST` and `CTX-V2-SLOW` source
   references. N2-D and N2-E retain `needs_review` because no schedule
   entry matches; this is triage guidance, not an attack verdict. Click rule
   evidence and the corresponding Zeek source lines.
5. Finish with the provenance boundary: the schedule was written by the
   project laboratory, and Wazuh output was not collected for these new
   cases. The page is a frozen offline snapshot, not live SOC ingestion.

The one-time comparison and its reviewer-provenance qualifications are in
`docs/V2_CHALLENGE_RESULT_2026-12-01.md`. The response's timestamp is a
receipt-time proxy, and reviewer packet isolation is user-attested rather
than independently verified. The ten-case counts are descriptive laboratory
results, not estimates of operational accuracy.

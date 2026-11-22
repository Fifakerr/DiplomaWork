# External SSH data suitability check — 22 November 2026

This check looked for a source that could supplement the small Kali lab
without treating repeated actions on one VM as independent operational data.
No external log entered the episode register, no labels were inferred, and
no model was trained.

## AIT Log Data Set V2.1

Source: [AIT-LDS V2.1 on Zenodo](https://zenodo.org/records/19483937).
The publisher describes eight simulated enterprise testbeds, including
authentication logs and separate line-level attack labels. To limit transfer,
the check used HTTP byte ranges to inspect the ZIP directory and individual
members of `russellmitchell_no-pcaps.zip` (522,084,364 bytes), without
downloading the archive. Its ZIP directory contained 14,898 members. The
20 directly collected `gather/*/logs/auth.log*` members contained no literal
`Failed password` or `Accepted password` lines. The one corresponding
`labels/intranet_server/logs/auth.log` member had eight attack-line records;
the inspected records described user switching and privilege escalation.

**Decision:** this archive is not a direct source of episodes for our current
password-failures-then-success SSH rule. This is a finding about the one
inspected archive and log subset, not a claim about every AIT testbed or
other authentication behaviors. AIT may still help the later multi-source
framework after a separate label and schema mapping.

## LogHub OpenSSH sample

Source: [LogHub OpenSSH](https://github.com/logpai/loghub/blob/master/OpenSSH/README.md),
specifically [`OpenSSH_2k.log`](https://github.com/logpai/loghub/blob/master/OpenSSH/OpenSSH_2k.log).
The 225,216-byte sample (SHA-256
`1E4912727FA88245113D41B16A0CD25CEADBA7F931E1C406542885B91254264F`)
contains 2,000 source lines. The current parser's header pattern matches all
2,000; its exact message patterns match 517 password failures and one
password success. Three other lines contain the words `Failed password` but
are deliberately skipped: two are syslog `message repeated 5 times`
summaries, and one contains an invalid username with extra whitespace.
The original sample is kept only in ignored `lab_inbox/`.

**Decision:** useful as an external parser-format check, not as labeled
attack/benign evaluation. The cited LogHub description documents a raw
OpenSSH log, but does not provide the authorisation or intent records needed
for our episode labels. Its one success also limits the current rule check.

## Later candidate

The [CSE-CIC-IDS2018 publisher page](https://www.unb.ca/cic/datasets/ids-2018.html)
documents a timed SSH brute-force scenario, system logs, network captures,
and labeled network flows. A bounded check of the public 14 February objects
is recorded in `docs/CSE_CIC_IDS2018_SSH_FEASIBILITY_2026-11-22.md`.
It found flow-level SSH labels but no SSH authentication messages in the
inspected victim log, and no host identifiers in the processed CSV. This is
a candidate for a separate network case, not an imported SSH benchmark today.

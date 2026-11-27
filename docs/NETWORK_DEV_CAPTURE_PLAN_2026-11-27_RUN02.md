# Repeat network engineering capture plan

Prepared before `network-dev-20261127-run02` capture. This is a fresh
**development-only engineering sample** following the incomplete run01.
The three planned actions, case codes, labels, 35-second separations and
loopback restriction are unchanged from `NETWORK_DEV_CAPTURE_PLAN_2026-11-27.md`:
25 connections to one temporary service, an authorised 16-port inventory,
and a simulated 16-port sweep. The first action now sends one byte on each
successful connection, and the capture remains open for three seconds after
the final action. These changes address capture completeness, not detector
performance. No network detector has been run on either capture.

Run02 is accepted only if the receipt confirms all 57 attempts, the PCAP
hash resolves, and Zeek produces 25 connections to port 28080 and all 16
destination ports for each sweep. If those checks fail, keep this run
diagnostic as well. Scenario labels remain in the separate receipt and must
not be read by the eventual network detector.

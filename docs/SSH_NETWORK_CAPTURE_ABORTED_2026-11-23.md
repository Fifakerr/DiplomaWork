# Invalid paired capture on 23 November 2026

The pre-registered `ssh-20261123-run01` plan was executed, but its second
action ran from `2026-11-23T17:37:17Z` to `2026-11-24T10:17:57Z`. Two failed
password attempts occurred on 23 November, while the third failure and
success occurred on 24 November. The three failures were therefore not
within the SSH rule's five-minute window. The first action was bounded
(`2026-11-23T16:34:41Z` to `16:34:46Z`), but the group is excluded from the
evaluation register and reported metrics because its planned action pair
was not completed as a valid group.

The original runner marked the second action `complete` after checking exit
codes and event counts; it did not check duration or local-date crossing.
That receipt is preserved unchanged as diagnostic evidence. The runner now
requires a same-date, same-offset action of at most 240 seconds and records
`needs_review` if that condition fails. A regression test covers the gap
and midnight crossing.

Raw receipt, journals, sanitised copies and the 56,736-byte loopback PCAP are
retained outside Git in ignored `lab_inbox/paired-ssh-20261123-run01-invalid/`.
The PCAP SHA-256 is
`69867035f9cca7b4e0855a96960d7bd1ddc36cdb9f44e73ab98e50a0945fe68f`.
Offline source-port and time matching linked all six journal password
outcomes to TCP streams, which demonstrates the join method only. The
invalid group supplies no detector performance evidence.

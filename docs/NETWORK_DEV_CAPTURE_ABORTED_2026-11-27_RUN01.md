# Diagnostic first network capture, not an evaluation source

The predeclared development-only plan was committed as `9991968` before
`network-dev-20261127-run01`. The Kali clone generated the three planned
actions and its receipt recorded 25, 16, and 16 connection attempts. The
16,166-byte PCAP has SHA-256
`0ae65f2d75c3589a85a70c26d609dbdab6ca8763aa331c2c67248be43ba275e7`.
`tcpdump` reported 193 captured packets and zero kernel drops.

The Zeek offline replay produced 46 `conn.log` rows: all 25 single-port
connections, all 16 authorised inventory attempts, but only the first five
of the 16 simulated sweep attempts. The captured file therefore fails the
plan's complete-episode check. It remains in ignored
`lab_inbox/network-dev-20261127-run01/` and in the Kali clone's data
partition for diagnosis. It is **not** a detector training, validation, or
evaluation sample.

The likely capture mechanics issue is immediate `tcpdump` interruption after
the last connection attempt, before queued packets were written. That is an
inference from the missing tail; it is not a proven root cause. The next run
will wait three seconds after the last action before stopping capture, while
keeping the same fixed loopback destination, episode actions, and labels.

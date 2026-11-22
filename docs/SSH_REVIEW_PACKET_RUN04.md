# SSH lab review packet: run04

Give the reviewer only this packet. It contains the sanitised journal lines
and operator action records. Initial scenario labels, rule outputs, tests,
and capture reports are deliberately omitted. Both actions took place in a
user-authorised local Kali VM on 22 November 2026 (guest UTC-05:00).
`127.0.0.1` is the VM's own loopback address. The logs show authentication
outcomes; the action records provide authorisation and simulation intent.

For each case, return the case code, a label (`benign`, `benign_unusual`,
`simulated_attack`, or `uncertain`), a short reason, a reviewer ID, and the
review completion time in UTC. `benign_unusual` means an authorised action
that resembles suspicious behaviour. If the action and log disagree or the
intent is unclear, choose `uncertain` and explain why. Do not infer intent
solely from the number of password failures.

## Case R04-A

Operator record: An authorised lab user deliberately entered two incorrect passwords in separate SSH connections, then the correct password for the same account.

```text
Nov 22 09:10:10 lab-host-01 sshd-session[1616]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 09:10:13 lab-host-01 sshd-session[1616]: Failed password for labuser from 127.0.0.1 port 40244 ssh2
Nov 22 09:10:14 lab-host-01 sshd-session[1616]: Connection closed by authenticating user labuser 127.0.0.1 port 40244 [preauth]
Nov 22 09:10:15 lab-host-01 unix_chkpwd[1622]: password check failed for user (labuser)
Nov 22 09:10:15 lab-host-01 sshd-session[1620]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 09:10:17 lab-host-01 sshd-session[1620]: Failed password for labuser from 127.0.0.1 port 40246 ssh2
Nov 22 09:10:19 lab-host-01 sshd-session[1620]: Connection closed by authenticating user labuser 127.0.0.1 port 40246 [preauth]
Nov 22 09:10:20 lab-host-01 sshd-session[1624]: Accepted password for labuser from 127.0.0.1 port 51912 ssh2
Nov 22 09:10:20 lab-host-01 sshd-session[1624]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
Nov 22 09:10:20 lab-host-01 sshd-session[1624]: pam_unix(sshd:session): session closed for user labuser
```

## Case R04-B

Operator record: The lab operator simulated credential guessing by entering three incorrect passwords in separate SSH connections, then the correct password for the same account. This was a controlled simulation, not an external compromise.

```text
Nov 22 09:15:22 lab-host-01 sshd-session[1666]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 09:15:24 lab-host-01 sshd-session[1666]: Failed password for labuser from 127.0.0.1 port 51326 ssh2
Nov 22 09:15:24 lab-host-01 sshd-session[1666]: Connection closed by authenticating user labuser 127.0.0.1 port 51326 [preauth]
Nov 22 09:15:24 lab-host-01 unix_chkpwd[1672]: password check failed for user (labuser)
Nov 22 09:15:25 lab-host-01 sshd-session[1670]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 09:15:27 lab-host-01 sshd-session[1670]: Failed password for labuser from 127.0.0.1 port 51334 ssh2
Nov 22 09:15:29 lab-host-01 sshd-session[1670]: Connection closed by authenticating user labuser 127.0.0.1 port 51334 [preauth]
Nov 22 09:15:30 lab-host-01 unix_chkpwd[1676]: password check failed for user (labuser)
Nov 22 09:15:30 lab-host-01 sshd-session[1674]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 09:15:32 lab-host-01 sshd-session[1674]: Failed password for labuser from 127.0.0.1 port 45822 ssh2
Nov 22 09:15:34 lab-host-01 sshd-session[1674]: Connection closed by authenticating user labuser 127.0.0.1 port 45822 [preauth]
Nov 22 09:15:34 lab-host-01 sshd-session[1678]: Accepted password for labuser from 127.0.0.1 port 45834 ssh2
Nov 22 09:15:35 lab-host-01 sshd-session[1678]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
Nov 22 09:15:35 lab-host-01 sshd-session[1678]: pam_unix(sshd:session): session closed for user labuser
```

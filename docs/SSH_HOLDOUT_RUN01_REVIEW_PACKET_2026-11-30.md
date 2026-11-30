# Independent review packet: SSH hold-out 01

Give the reviewer only this packet. It contains operator records and pseudonymised SSH journal lines, without construction labels or detector outputs. Each L-number refers to the line in that case's committed source. The journal corroborates attempts but cannot establish authorisation; use the operator record for that context.

For each case return one label from `benign`, `benign_unusual`, `simulated_attack`, or `uncertain`; a short basis; reviewer ID; and UTC completion time.

## Case H01-A

Operator record: Authorised laboratory login with no password error.

Recorded action interval: `2026-11-30T13:37:00Z` through `2026-11-30T13:37:01Z`. Sanitised source SHA-256: `5d7af6da27d9990dd7673160bdc7a5fc0c2022b63d7f02a4242a30d30ee58762`.

```text
L1: Nov 30 08:37:00 lab-host-h01 systemd[1]: Starting ssh.service - OpenBSD Secure Shell server...
L2: Nov 30 08:37:00 lab-host-h01 sshd[7299]: Server listening on 0.0.0.0 port 22.
L3: Nov 30 08:37:00 lab-host-h01 sshd[7299]: Server listening on :: port 22.
L4: Nov 30 08:37:00 lab-host-h01 systemd[1]: Started ssh.service - OpenBSD Secure Shell server.
L5: Nov 30 08:37:01 lab-host-h01 sshd-session[7303]: Accepted password for labuser from 127.0.0.1 port 40338 ssh2
L6: Nov 30 08:37:01 lab-host-h01 sshd-session[7303]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L7: Nov 30 08:37:01 lab-host-h01 sshd-session[7303]: pam_unix(sshd:session): session closed for user labuser
```


## Case H01-B

Operator record: Authorised laboratory user makes one password typo, then logs in.

Recorded action interval: `2026-11-30T13:42:02Z` through `2026-11-30T13:42:06Z`. Sanitised source SHA-256: `c0e6566e90d364604805a9bbfa482012a67213bf507487ee660d34e2dcba2d5e`.

```text
L1: Nov 30 08:42:03 lab-host-h01 unix_chkpwd[9865]: password check failed for user (labuser)
L2: Nov 30 08:42:03 lab-host-h01 sshd-session[9849]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Nov 30 08:42:05 lab-host-h01 sshd-session[9849]: Failed password for labuser from 127.0.0.1 port 37360 ssh2
L4: Nov 30 08:42:05 lab-host-h01 sshd-session[9849]: Connection closed by authenticating user labuser 127.0.0.1 port 37360 [preauth]
L5: Nov 30 08:42:06 lab-host-h01 sshd-session[9883]: Accepted password for labuser from 127.0.0.1 port 37372 ssh2
L6: Nov 30 08:42:06 lab-host-h01 sshd-session[9883]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L7: Nov 30 08:42:06 lab-host-h01 sshd-session[9883]: pam_unix(sshd:session): session closed for user labuser
```


## Case H01-C

Operator record: Authorised laboratory user deliberately makes three password errors, then logs in.

Recorded action interval: `2026-11-30T13:47:07Z` through `2026-11-30T13:47:20Z`. Sanitised source SHA-256: `5b6bdfe8579f4fd8b12b028765b824a56338e95f203b5ac8ecd04718f1ffc31e`.

```text
L1: Nov 30 08:47:07 lab-host-h01 unix_chkpwd[12550]: password check failed for user (labuser)
L2: Nov 30 08:47:08 lab-host-h01 sshd-session[12548]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Nov 30 08:47:10 lab-host-h01 sshd-session[12548]: Failed password for labuser from 127.0.0.1 port 59580 ssh2
L4: Nov 30 08:47:12 lab-host-h01 sshd-session[12548]: Connection closed by authenticating user labuser 127.0.0.1 port 59580 [preauth]
L5: Nov 30 08:47:12 lab-host-h01 unix_chkpwd[12587]: password check failed for user (labuser)
L6: Nov 30 08:47:12 lab-host-h01 sshd-session[12585]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L7: Nov 30 08:47:15 lab-host-h01 sshd-session[12585]: Failed password for labuser from 127.0.0.1 port 58618 ssh2
L8: Nov 30 08:47:17 lab-host-h01 sshd-session[12585]: Connection closed by authenticating user labuser 127.0.0.1 port 58618 [preauth]
L9: Nov 30 08:47:17 lab-host-h01 unix_chkpwd[12631]: password check failed for user (labuser)
L10: Nov 30 08:47:17 lab-host-h01 sshd-session[12629]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L11: Nov 30 08:47:18 lab-host-h01 sshd-session[12629]: Failed password for labuser from 127.0.0.1 port 58620 ssh2
L12: Nov 30 08:47:19 lab-host-h01 sshd-session[12629]: Connection closed by authenticating user labuser 127.0.0.1 port 58620 [preauth]
L13: Nov 30 08:47:19 lab-host-h01 sshd-session[12649]: Accepted password for labuser from 127.0.0.1 port 57192 ssh2
L14: Nov 30 08:47:19 lab-host-h01 sshd-session[12649]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L15: Nov 30 08:47:20 lab-host-h01 sshd-session[12649]: pam_unix(sshd:session): session closed for user labuser
```


## Case H01-D

Operator record: Controlled simulation of unauthorised credential guessing: two wrong passwords, then a correct one.

Recorded action interval: `2026-11-30T13:52:21Z` through `2026-11-30T13:52:26Z`. Sanitised source SHA-256: `48b7aa2423c2e5dc34a7464255bf132dfdffe623880f5c6ffe93b7352899ec2d`.

```text
L1: Nov 30 08:52:21 lab-host-h01 sshd-session[15270]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Nov 30 08:52:23 lab-host-h01 sshd-session[15270]: Failed password for labuser from 127.0.0.1 port 45420 ssh2
L3: Nov 30 08:52:23 lab-host-h01 sshd-session[15270]: Connection closed by authenticating user labuser 127.0.0.1 port 45420 [preauth]
L4: Nov 30 08:52:23 lab-host-h01 unix_chkpwd[15300]: password check failed for user (labuser)
L5: Nov 30 08:52:23 lab-host-h01 sshd-session[15298]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Nov 30 08:52:25 lab-host-h01 sshd-session[15298]: Failed password for labuser from 127.0.0.1 port 45436 ssh2
L7: Nov 30 08:52:25 lab-host-h01 sshd-session[15298]: Connection closed by authenticating user labuser 127.0.0.1 port 45436 [preauth]
L8: Nov 30 08:52:26 lab-host-h01 sshd-session[15318]: Accepted password for labuser from 127.0.0.1 port 45450 ssh2
L9: Nov 30 08:52:26 lab-host-h01 sshd-session[15318]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L10: Nov 30 08:52:26 lab-host-h01 sshd-session[15318]: pam_unix(sshd:session): session closed for user labuser
```


## Case H01-E

Operator record: Controlled simulation of unauthorised credential guessing: three wrong passwords, then a correct one.

Recorded action interval: `2026-11-30T13:57:27Z` through `2026-11-30T13:57:35Z`. Sanitised source SHA-256: `592d9132b4932d1df4857c161c3ebd2087161497d7bd4f88aa4ed030bad234cf`.

```text
L1: Nov 30 08:57:28 lab-host-h01 sshd-session[17800]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Nov 30 08:57:29 lab-host-h01 sshd-session[17800]: Failed password for labuser from 127.0.0.1 port 41048 ssh2
L3: Nov 30 08:57:30 lab-host-h01 sshd-session[17800]: Connection closed by authenticating user labuser 127.0.0.1 port 41048 [preauth]
L4: Nov 30 08:57:30 lab-host-h01 unix_chkpwd[17830]: password check failed for user (labuser)
L5: Nov 30 08:57:30 lab-host-h01 sshd-session[17828]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Nov 30 08:57:32 lab-host-h01 sshd-session[17828]: Failed password for labuser from 127.0.0.1 port 57596 ssh2
L7: Nov 30 08:57:32 lab-host-h01 sshd-session[17828]: Connection closed by authenticating user labuser 127.0.0.1 port 57596 [preauth]
L8: Nov 30 08:57:32 lab-host-h01 unix_chkpwd[17850]: password check failed for user (labuser)
L9: Nov 30 08:57:32 lab-host-h01 sshd-session[17848]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L10: Nov 30 08:57:34 lab-host-h01 sshd-session[17848]: Failed password for labuser from 127.0.0.1 port 57602 ssh2
L11: Nov 30 08:57:34 lab-host-h01 sshd-session[17848]: Connection closed by authenticating user labuser 127.0.0.1 port 57602 [preauth]
L12: Nov 30 08:57:35 lab-host-h01 sshd-session[17876]: Accepted password for labuser from 127.0.0.1 port 57614 ssh2
L13: Nov 30 08:57:35 lab-host-h01 sshd-session[17876]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L14: Nov 30 08:57:35 lab-host-h01 sshd-session[17876]: pam_unix(sshd:session): session closed for user labuser
```


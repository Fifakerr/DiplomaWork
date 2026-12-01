# Independent review packet: SSH hold-out 01

Give the reviewer only this packet. It contains operator records and pseudonymised SSH journal lines, without construction labels or detector outputs. Each L-number refers to the line in that case's committed source. The journal corroborates attempts but cannot establish authorisation; use the operator record for that context.

For each case return one label from `benign`, `benign_unusual`, `simulated_attack`, or `uncertain`; a short basis; reviewer ID; and UTC completion time.

## Case S2-A

Operator record: Authorised password login without a mistake.

Recorded action interval: `2026-12-01T12:59:56Z` through `2026-12-01T12:59:56Z`. Sanitised source SHA-256: `3db76a0dd7ddf24499bfebbf68500c8007e4c832ac7560638bc46c0cce2c7e42`.

```text
L1: Dec 01 07:59:56 lab-host-v2 sshd-session[3513]: Accepted password for labuser from 127.0.0.1 port 37728 ssh2
L2: Dec 01 07:59:56 lab-host-v2 sshd-session[3513]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L3: Dec 01 07:59:56 lab-host-v2 sshd-session[3513]: pam_unix(sshd:session): session closed for user labuser
```


## Case S2-B

Operator record: Authorised user makes one password mistake before login.

Recorded action interval: `2026-12-01T13:04:57Z` through `2026-12-01T13:05:01Z`. Sanitised source SHA-256: `6a0ba46a21dfd0f1757d9db3369b6b0ae93b1459e8f3b74f58037dc0c6ed980d`.

```text
L1: Dec 01 08:04:58 lab-host-v2 sshd-session[5892]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Dec 01 08:05:00 lab-host-v2 sshd-session[5892]: Failed password for labuser from 127.0.0.1 port 43920 ssh2
L3: Dec 01 08:05:00 lab-host-v2 sshd-session[5892]: Connection closed by authenticating user labuser 127.0.0.1 port 43920 [preauth]
L4: Dec 01 08:05:00 lab-host-v2 sshd-session[5917]: Accepted password for labuser from 127.0.0.1 port 43932 ssh2
L5: Dec 01 08:05:01 lab-host-v2 sshd-session[5917]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L6: Dec 01 08:05:01 lab-host-v2 sshd-session[5917]: pam_unix(sshd:session): session closed for user labuser
```


## Case S2-C

Operator record: Authorised user makes three mistakes before login.

Recorded action interval: `2026-12-01T13:10:02Z` through `2026-12-01T13:10:15Z`. Sanitised source SHA-256: `857fa49699784945c1690139ad2b4ad2ce44ee9b1f0070068536140c7a929f88`.

```text
L1: Dec 01 08:10:03 lab-host-v2 sshd-session[8177]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Dec 01 08:10:06 lab-host-v2 sshd-session[8177]: Failed password for labuser from 127.0.0.1 port 37568 ssh2
L3: Dec 01 08:10:07 lab-host-v2 sshd-session[8177]: Connection closed by authenticating user labuser 127.0.0.1 port 37568 [preauth]
L4: Dec 01 08:10:08 lab-host-v2 unix_chkpwd[8223]: password check failed for user (labuser)
L5: Dec 01 08:10:08 lab-host-v2 sshd-session[8221]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Dec 01 08:10:10 lab-host-v2 sshd-session[8221]: Failed password for labuser from 127.0.0.1 port 53846 ssh2
L7: Dec 01 08:10:12 lab-host-v2 sshd-session[8221]: Connection closed by authenticating user labuser 127.0.0.1 port 53846 [preauth]
L8: Dec 01 08:10:12 lab-host-v2 unix_chkpwd[8267]: password check failed for user (labuser)
L9: Dec 01 08:10:12 lab-host-v2 sshd-session[8265]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L10: Dec 01 08:10:14 lab-host-v2 sshd-session[8265]: Failed password for labuser from 127.0.0.1 port 53856 ssh2
L11: Dec 01 08:10:14 lab-host-v2 sshd-session[8265]: Connection closed by authenticating user labuser 127.0.0.1 port 53856 [preauth]
L12: Dec 01 08:10:15 lab-host-v2 sshd-session[8285]: Accepted password for labuser from 127.0.0.1 port 49650 ssh2
L13: Dec 01 08:10:15 lab-host-v2 sshd-session[8285]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L14: Dec 01 08:10:15 lab-host-v2 sshd-session[8285]: pam_unix(sshd:session): session closed for user labuser
```


## Case S2-D

Operator record: Controlled simulation of unauthorised guessing with three failures before login.

Recorded action interval: `2026-12-01T13:15:16Z` through `2026-12-01T13:15:29Z`. Sanitised source SHA-256: `146ec2b3a84d9e29e7ed2065dd5554e38cb1c580d2eb46219ce73ae310fe40db`.

```text
L1: Dec 01 08:15:17 lab-host-v2 sshd-session[10629]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Dec 01 08:15:19 lab-host-v2 sshd-session[10629]: Failed password for labuser from 127.0.0.1 port 39258 ssh2
L3: Dec 01 08:15:21 lab-host-v2 sshd-session[10629]: Connection closed by authenticating user labuser 127.0.0.1 port 39258 [preauth]
L4: Dec 01 08:15:22 lab-host-v2 unix_chkpwd[10675]: password check failed for user (labuser)
L5: Dec 01 08:15:22 lab-host-v2 sshd-session[10673]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Dec 01 08:15:24 lab-host-v2 sshd-session[10673]: Failed password for labuser from 127.0.0.1 port 39272 ssh2
L7: Dec 01 08:15:26 lab-host-v2 sshd-session[10673]: Connection closed by authenticating user labuser 127.0.0.1 port 39272 [preauth]
L8: Dec 01 08:15:27 lab-host-v2 sshd-session[10717]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L9: Dec 01 08:15:28 lab-host-v2 sshd-session[10717]: Failed password for labuser from 127.0.0.1 port 34534 ssh2
L10: Dec 01 08:15:29 lab-host-v2 sshd-session[10717]: Connection closed by authenticating user labuser 127.0.0.1 port 34534 [preauth]
L11: Dec 01 08:15:29 lab-host-v2 sshd-session[10737]: Accepted password for labuser from 127.0.0.1 port 34546 ssh2
L12: Dec 01 08:15:29 lab-host-v2 sshd-session[10737]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L13: Dec 01 08:15:29 lab-host-v2 sshd-session[10737]: pam_unix(sshd:session): session closed for user labuser
```


## Case S2-E

Operator record: Controlled simulation of unauthorised guessing with two failures before login.

Recorded action interval: `2026-12-01T13:20:30Z` through `2026-12-01T13:20:41Z`. Sanitised source SHA-256: `2f0f94974d1ba062876ce137f842d7d5d986bbe81a0acb30b0b8222a3b9f70ae`.

```text
L1: Dec 01 08:20:31 lab-host-v2 sshd-session[12940]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Dec 01 08:20:34 lab-host-v2 sshd-session[12940]: Failed password for labuser from 127.0.0.1 port 38176 ssh2
L3: Dec 01 08:20:36 lab-host-v2 sshd-session[12940]: Connection closed by authenticating user labuser 127.0.0.1 port 38176 [preauth]
L4: Dec 01 08:20:36 lab-host-v2 unix_chkpwd[12986]: password check failed for user (labuser)
L5: Dec 01 08:20:36 lab-host-v2 sshd-session[12984]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Dec 01 08:20:39 lab-host-v2 sshd-session[12984]: Failed password for labuser from 127.0.0.1 port 40238 ssh2
L7: Dec 01 08:20:40 lab-host-v2 sshd-session[12984]: Connection closed by authenticating user labuser 127.0.0.1 port 40238 [preauth]
L8: Dec 01 08:20:41 lab-host-v2 sshd-session[13020]: Accepted password for labuser from 127.0.0.1 port 40246 ssh2
L9: Dec 01 08:20:41 lab-host-v2 sshd-session[13020]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L10: Dec 01 08:20:41 lab-host-v2 sshd-session[13020]: pam_unix(sshd:session): session closed for user labuser
```


# Independent review packet: SSH hold-out 02

Give the reviewer only this packet. It contains operator records and pseudonymised SSH journal lines, without construction labels or detector outputs. Each L-number refers to the line in that case's committed source. The journal corroborates attempts but cannot establish authorisation; use the operator record for that context.

For each case return one label from `benign`, `benign_unusual`, `simulated_attack`, or `uncertain`; a short basis; reviewer ID; and UTC completion time.

## Case H02-A

Operator record: Authorised laboratory user makes one password error in a separate SSH connection, then logs in.

Recorded action interval: `2026-11-30T14:02:36Z` through `2026-11-30T14:02:39Z`. Sanitised source SHA-256: `6305991daece58c095266abab796c0ebc415218a74a9306c0bca86b3615ac636`.

```text
L1: Nov 30 09:02:36 lab-host-h02 unix_chkpwd[20502]: password check failed for user (labuser)
L2: Nov 30 09:02:36 lab-host-h02 sshd-session[20500]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Nov 30 09:02:38 lab-host-h02 sshd-session[20500]: Failed password for labuser from 127.0.0.1 port 47614 ssh2
L4: Nov 30 09:02:38 lab-host-h02 sshd-session[20500]: Connection closed by authenticating user labuser 127.0.0.1 port 47614 [preauth]
L5: Nov 30 09:02:38 lab-host-h02 sshd-session[20528]: Accepted password for labuser from 127.0.0.1 port 36412 ssh2
L6: Nov 30 09:02:38 lab-host-h02 sshd-session[20528]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L7: Nov 30 09:02:39 lab-host-h02 sshd-session[20528]: pam_unix(sshd:session): session closed for user labuser
```


## Case H02-B

Operator record: Authorised laboratory user deliberately makes two password errors, then logs in.

Recorded action interval: `2026-11-30T14:07:40Z` through `2026-11-30T14:07:47Z`. Sanitised source SHA-256: `539904086ab6f555f50645aebe4a1783090b1cd45a02306dcff32d0020b58b9f`.

```text
L1: Nov 30 09:07:40 lab-host-h02 sshd-session[23211]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Nov 30 09:07:42 lab-host-h02 sshd-session[23211]: Failed password for labuser from 127.0.0.1 port 47556 ssh2
L3: Nov 30 09:07:44 lab-host-h02 sshd-session[23211]: Connection closed by authenticating user labuser 127.0.0.1 port 47556 [preauth]
L4: Nov 30 09:07:45 lab-host-h02 unix_chkpwd[23257]: password check failed for user (labuser)
L5: Nov 30 09:07:45 lab-host-h02 sshd-session[23255]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Nov 30 09:07:46 lab-host-h02 sshd-session[23255]: Failed password for labuser from 127.0.0.1 port 47558 ssh2
L7: Nov 30 09:07:47 lab-host-h02 sshd-session[23255]: Connection closed by authenticating user labuser 127.0.0.1 port 47558 [preauth]
L8: Nov 30 09:07:47 lab-host-h02 sshd-session[23283]: Accepted password for labuser from 127.0.0.1 port 47566 ssh2
L9: Nov 30 09:07:47 lab-host-h02 sshd-session[23283]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L10: Nov 30 09:07:47 lab-host-h02 sshd-session[23283]: pam_unix(sshd:session): session closed for user labuser
```


## Case H02-C

Operator record: Authorised laboratory user deliberately makes four password errors, then logs in.

Recorded action interval: `2026-11-30T14:12:48Z` through `2026-11-30T14:13:03Z`. Sanitised source SHA-256: `fa36cc06409a5d79b483116ddb051f647853d3d336b6a49b9c9b7f4c6283ba60`.

```text
L1: Nov 30 09:12:49 lab-host-h02 unix_chkpwd[25822]: password check failed for user (labuser)
L2: Nov 30 09:12:49 lab-host-h02 sshd-session[25820]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Nov 30 09:12:50 lab-host-h02 sshd-session[25820]: Failed password for labuser from 127.0.0.1 port 33616 ssh2
L4: Nov 30 09:12:51 lab-host-h02 sshd-session[25820]: Connection closed by authenticating user labuser 127.0.0.1 port 33616 [preauth]
L5: Nov 30 09:12:51 lab-host-h02 unix_chkpwd[25842]: password check failed for user (labuser)
L6: Nov 30 09:12:51 lab-host-h02 sshd-session[25840]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L7: Nov 30 09:12:53 lab-host-h02 sshd-session[25840]: Failed password for labuser from 127.0.0.1 port 33628 ssh2
L8: Nov 30 09:12:55 lab-host-h02 sshd-session[25840]: Connection closed by authenticating user labuser 127.0.0.1 port 33628 [preauth]
L9: Nov 30 09:12:56 lab-host-h02 unix_chkpwd[25886]: password check failed for user (labuser)
L10: Nov 30 09:12:56 lab-host-h02 sshd-session[25884]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L11: Nov 30 09:12:58 lab-host-h02 sshd-session[25884]: Failed password for labuser from 127.0.0.1 port 33638 ssh2
L12: Nov 30 09:13:00 lab-host-h02 sshd-session[25884]: Connection closed by authenticating user labuser 127.0.0.1 port 33638 [preauth]
L13: Nov 30 09:13:01 lab-host-h02 sshd-session[25928]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L14: Nov 30 09:13:02 lab-host-h02 sshd-session[25928]: Failed password for labuser from 127.0.0.1 port 48278 ssh2
L15: Nov 30 09:13:03 lab-host-h02 sshd-session[25928]: Connection closed by authenticating user labuser 127.0.0.1 port 48278 [preauth]
L16: Nov 30 09:13:03 lab-host-h02 sshd-session[25948]: Accepted password for labuser from 127.0.0.1 port 48282 ssh2
L17: Nov 30 09:13:03 lab-host-h02 sshd-session[25948]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L18: Nov 30 09:13:03 lab-host-h02 sshd-session[25948]: pam_unix(sshd:session): session closed for user labuser
```


## Case H02-D

Operator record: Controlled simulation of unauthorised credential guessing: three wrong passwords, then a correct one.

Recorded action interval: `2026-11-30T14:18:04Z` through `2026-11-30T14:18:14Z`. Sanitised source SHA-256: `b54984acfa6ed9b8906439e859358925549383de94a8d13b8585a8679cde6155`.

```text
L1: Nov 30 09:18:05 lab-host-h02 unix_chkpwd[28575]: password check failed for user (labuser)
L2: Nov 30 09:18:05 lab-host-h02 sshd-session[28573]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Nov 30 09:18:06 lab-host-h02 sshd-session[28573]: Failed password for labuser from 127.0.0.1 port 44734 ssh2
L4: Nov 30 09:18:07 lab-host-h02 sshd-session[28573]: Connection closed by authenticating user labuser 127.0.0.1 port 44734 [preauth]
L5: Nov 30 09:18:07 lab-host-h02 unix_chkpwd[28603]: password check failed for user (labuser)
L6: Nov 30 09:18:07 lab-host-h02 sshd-session[28601]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L7: Nov 30 09:18:09 lab-host-h02 sshd-session[28601]: Failed password for labuser from 127.0.0.1 port 44738 ssh2
L8: Nov 30 09:18:11 lab-host-h02 sshd-session[28601]: Connection closed by authenticating user labuser 127.0.0.1 port 44738 [preauth]
L9: Nov 30 09:18:11 lab-host-h02 unix_chkpwd[28639]: password check failed for user (labuser)
L10: Nov 30 09:18:11 lab-host-h02 sshd-session[28637]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L11: Nov 30 09:18:14 lab-host-h02 sshd-session[28637]: Failed password for labuser from 127.0.0.1 port 45738 ssh2
L12: Nov 30 09:18:14 lab-host-h02 sshd-session[28637]: Connection closed by authenticating user labuser 127.0.0.1 port 45738 [preauth]
L13: Nov 30 09:18:14 lab-host-h02 sshd-session[28665]: Accepted password for labuser from 127.0.0.1 port 45742 ssh2
L14: Nov 30 09:18:14 lab-host-h02 sshd-session[28665]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L15: Nov 30 09:18:14 lab-host-h02 sshd-session[28665]: pam_unix(sshd:session): session closed for user labuser
```


## Case H02-E

Operator record: Controlled simulation of unauthorised credential guessing: four wrong passwords, then a correct one.

Recorded action interval: `2026-11-30T14:23:15Z` through `2026-11-30T14:23:30Z`. Sanitised source SHA-256: `8c1b7251afb9a79835f7bb70f01df090452642193859f12329428c1c45b2096b`.

```text
L1: Nov 30 09:23:16 lab-host-h02 unix_chkpwd[31280]: password check failed for user (labuser)
L2: Nov 30 09:23:16 lab-host-h02 sshd-session[31278]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Nov 30 09:23:18 lab-host-h02 sshd-session[31278]: Failed password for labuser from 127.0.0.1 port 44358 ssh2
L4: Nov 30 09:23:18 lab-host-h02 sshd-session[31278]: Connection closed by authenticating user labuser 127.0.0.1 port 44358 [preauth]
L5: Nov 30 09:23:18 lab-host-h02 unix_chkpwd[31300]: password check failed for user (labuser)
L6: Nov 30 09:23:18 lab-host-h02 sshd-session[31298]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L7: Nov 30 09:23:21 lab-host-h02 sshd-session[31298]: Failed password for labuser from 127.0.0.1 port 38348 ssh2
L8: Nov 30 09:23:23 lab-host-h02 sshd-session[31298]: Connection closed by authenticating user labuser 127.0.0.1 port 38348 [preauth]
L9: Nov 30 09:23:23 lab-host-h02 unix_chkpwd[31344]: password check failed for user (labuser)
L10: Nov 30 09:23:23 lab-host-h02 sshd-session[31342]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L11: Nov 30 09:23:25 lab-host-h02 sshd-session[31342]: Failed password for labuser from 127.0.0.1 port 38354 ssh2
L12: Nov 30 09:23:25 lab-host-h02 sshd-session[31342]: Connection closed by authenticating user labuser 127.0.0.1 port 38354 [preauth]
L13: Nov 30 09:23:25 lab-host-h02 unix_chkpwd[31372]: password check failed for user (labuser)
L14: Nov 30 09:23:25 lab-host-h02 sshd-session[31362]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L15: Nov 30 09:23:28 lab-host-h02 sshd-session[31362]: Failed password for labuser from 127.0.0.1 port 38360 ssh2
L16: Nov 30 09:23:30 lab-host-h02 sshd-session[31362]: Connection closed by authenticating user labuser 127.0.0.1 port 38360 [preauth]
L17: Nov 30 09:23:30 lab-host-h02 sshd-session[31406]: Accepted password for labuser from 127.0.0.1 port 45624 ssh2
L18: Nov 30 09:23:30 lab-host-h02 sshd-session[31406]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L19: Nov 30 09:23:30 lab-host-h02 sshd-session[31406]: pam_unix(sshd:session): session closed for user labuser
```


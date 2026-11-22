# SSH lab review packet: four episodes

Give a reviewer only this packet. It contains the sanitised journals and
operator action records, without the project's initial labels, rule results,
tests, or capture reports. The actions occurred in a user-authorised local
Kali VM on 22 November 2026 (guest UTC-05:00). `127.0.0.1` is the VM's own
loopback address. The logs establish authentication outcomes, while the
operator records supply authorisation and simulation intent.

For each case, return the case code, a label (`benign`, `benign_unusual`,
`simulated_attack`, or `uncertain`), a short basis, a reviewer ID, and review
completion time in UTC. `benign_unusual` means an authorised action that
resembles suspicious behaviour. If the action record and log do not match,
or the intent is unclear, choose `uncertain` and explain why. Do not infer
intent solely from the number of password failures.

## Case R02-A

Operator record: an authorised lab user entered one incorrect password and
then the correct password for the same account.

```text
Nov 22 07:56:44 lab-host-01 unix_chkpwd[1246]: password check failed for user (labuser)
Nov 22 07:56:44 lab-host-01 sshd-session[1244]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 07:56:46 lab-host-01 sshd-session[1244]: Failed password for labuser from 127.0.0.1 port 36710 ssh2
Nov 22 07:56:48 lab-host-01 sshd-session[1244]: Connection closed by authenticating user labuser 127.0.0.1 port 36710 [preauth]
Nov 22 07:56:50 lab-host-01 sshd-session[1250]: Accepted password for labuser from 127.0.0.1 port 46544 ssh2
Nov 22 07:56:50 lab-host-01 sshd-session[1250]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
Nov 22 07:56:51 lab-host-01 sshd-session[1250]: pam_unix(sshd:session): session closed for user labuser
```

## Case R02-B

Operator record: the lab operator simulated credential guessing by entering
three incorrect passwords and then the correct password for the same account.
This was a controlled simulation, not an external compromise.

```text
Nov 22 08:02:05 lab-host-01 sshd-session[1331]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 08:02:07 lab-host-01 sshd-session[1331]: Failed password for labuser from 127.0.0.1 port 44016 ssh2
Nov 22 08:02:07 lab-host-01 sshd-session[1331]: Connection closed by authenticating user labuser 127.0.0.1 port 44016 [preauth]
Nov 22 08:02:09 lab-host-01 sshd-session[1338]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 08:02:11 lab-host-01 sshd-session[1338]: Failed password for labuser from 127.0.0.1 port 57852 ssh2
Nov 22 08:02:13 lab-host-01 sshd-session[1338]: Connection closed by authenticating user labuser 127.0.0.1 port 57852 [preauth]
Nov 22 08:02:14 lab-host-01 sshd-session[1344]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 08:02:16 lab-host-01 sshd-session[1344]: Failed password for labuser from 127.0.0.1 port 57868 ssh2
Nov 22 08:02:16 lab-host-01 sshd-session[1344]: Connection closed by authenticating user labuser 127.0.0.1 port 57868 [preauth]
Nov 22 08:02:17 lab-host-01 sshd-session[1350]: Accepted password for labuser from 127.0.0.1 port 42422 ssh2
Nov 22 08:02:18 lab-host-01 sshd-session[1350]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
Nov 22 08:02:18 lab-host-01 sshd-session[1350]: pam_unix(sshd:session): session closed for user labuser
```

## Case R03-A

Operator record: an authorised lab user deliberately entered three incorrect
passwords and then the correct password for the same account.

```text
Nov 22 08:07:30 lab-host-01 unix_chkpwd[1441]: password check failed for user (labuser)
Nov 22 08:07:30 lab-host-01 sshd-session[1439]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 08:07:33 lab-host-01 sshd-session[1439]: Failed password for labuser from 127.0.0.1 port 51014 ssh2
Nov 22 08:07:34 lab-host-01 sshd-session[1439]: Connection closed by authenticating user labuser 127.0.0.1 port 51014 [preauth]
Nov 22 08:07:35 lab-host-01 sshd-session[1448]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 08:07:37 lab-host-01 sshd-session[1448]: Failed password for labuser from 127.0.0.1 port 51018 ssh2
Nov 22 08:07:40 lab-host-01 sshd-session[1448]: Connection closed by authenticating user labuser 127.0.0.1 port 51018 [preauth]
Nov 22 08:07:40 lab-host-01 sshd-session[1454]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 08:07:42 lab-host-01 sshd-session[1454]: Failed password for labuser from 127.0.0.1 port 55210 ssh2
Nov 22 08:07:45 lab-host-01 sshd-session[1454]: Connection closed by authenticating user labuser 127.0.0.1 port 55210 [preauth]
Nov 22 08:07:46 lab-host-01 sshd-session[1460]: Accepted password for labuser from 127.0.0.1 port 55212 ssh2
Nov 22 08:07:46 lab-host-01 sshd-session[1460]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
Nov 22 08:07:47 lab-host-01 sshd-session[1460]: pam_unix(sshd:session): session closed for user labuser
```

## Case R03-B

Operator record: the lab operator simulated credential guessing by entering
two incorrect passwords and then the correct password for the same account.
This was a controlled simulation, not an external compromise.

```text
Nov 22 08:13:06 lab-host-01 sshd-session[1597]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 08:13:08 lab-host-01 sshd-session[1597]: Failed password for labuser from 127.0.0.1 port 34994 ssh2
Nov 22 08:13:10 lab-host-01 sshd-session[1597]: Connection closed by authenticating user labuser 127.0.0.1 port 34994 [preauth]
Nov 22 08:13:11 lab-host-01 unix_chkpwd[1605]: password check failed for user (labuser)
Nov 22 08:13:11 lab-host-01 sshd-session[1603]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 22 08:13:14 lab-host-01 sshd-session[1603]: Failed password for labuser from 127.0.0.1 port 35000 ssh2
Nov 22 08:13:15 lab-host-01 sshd-session[1603]: Connection closed by authenticating user labuser 127.0.0.1 port 35000 [preauth]
Nov 22 08:13:16 lab-host-01 sshd-session[1609]: Accepted password for labuser from 127.0.0.1 port 53776 ssh2
Nov 22 08:13:16 lab-host-01 sshd-session[1609]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
Nov 22 08:13:17 lab-host-01 sshd-session[1609]: pam_unix(sshd:session): session closed for user labuser
```

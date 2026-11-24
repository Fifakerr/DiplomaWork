# SSH lab review packet: paired journal and loopback capture

Give the reviewer this packet only. These two actions took place in the
user-authorised Kali lab on 24 November 2026, with guest UTC offset -05:00.
The SSH target was the guest's own `127.0.0.1`. The journals show password
outcomes; the operator records provide authorisation and simulation intent.
The loopback PCAP confirms connection timing and ports, but its encrypted
payload does not reveal whether a password was accepted.

For each case, return the case code; one label from `benign`,
`benign_unusual`, `simulated_attack`, or `uncertain`; a short basis; reviewer
ID; and review completion time in UTC. Choose `uncertain` if the record and
journal disagree. Do not infer authorisation solely from failure counts.

## Case N01-A

Operator record: An authorised lab user entered one incorrect password in an
SSH connection, then the correct password in a second connection to the same
account.

```text
Nov 24 05:29:25 lab-host-01 sshd-session[1792]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 24 05:29:27 lab-host-01 sshd-session[1792]: Failed password for labuser from 127.0.0.1 port 55810 ssh2
Nov 24 05:29:27 lab-host-01 sshd-session[1792]: Connection closed by authenticating user labuser 127.0.0.1 port 55810 [preauth]
Nov 24 05:29:28 lab-host-01 sshd-session[1796]: Accepted password for labuser from 127.0.0.1 port 55816 ssh2
Nov 24 05:29:28 lab-host-01 sshd-session[1796]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
Nov 24 05:29:28 lab-host-01 sshd-session[1796]: pam_unix(sshd:session): session closed for user labuser
```

## Case N01-B

Operator record: The lab operator simulated credential guessing by entering
three incorrect passwords in three separate SSH connections, then the correct
password for the same account. This was a controlled training simulation.

```text
Nov 24 05:34:30 lab-host-01 sshd-session[1845]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 24 05:34:33 lab-host-01 sshd-session[1845]: Failed password for labuser from 127.0.0.1 port 50412 ssh2
Nov 24 05:34:35 lab-host-01 sshd-session[1845]: Connection closed by authenticating user labuser 127.0.0.1 port 50412 [preauth]
Nov 24 05:34:35 lab-host-01 sshd-session[1849]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 24 05:34:38 lab-host-01 sshd-session[1849]: Failed password for labuser from 127.0.0.1 port 52960 ssh2
Nov 24 05:34:40 lab-host-01 sshd-session[1849]: Connection closed by authenticating user labuser 127.0.0.1 port 52960 [preauth]
Nov 24 05:34:40 lab-host-01 sshd-session[1853]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
Nov 24 05:34:43 lab-host-01 sshd-session[1853]: Failed password for labuser from 127.0.0.1 port 58702 ssh2
Nov 24 05:34:45 lab-host-01 sshd-session[1853]: Connection closed by authenticating user labuser 127.0.0.1 port 58702 [preauth]
Nov 24 05:34:45 lab-host-01 sshd-session[1857]: Accepted password for labuser from 127.0.0.1 port 58714 ssh2
Nov 24 05:34:45 lab-host-01 sshd-session[1857]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
Nov 24 05:34:45 lab-host-01 sshd-session[1857]: pam_unix(sshd:session): session closed for user labuser
```

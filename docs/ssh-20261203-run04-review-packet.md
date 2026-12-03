# Independent review packet: ssh-20261203-run04

Give the reviewer only this packet. It contains operator records and pseudonymised SSH journal lines, without construction labels, model features, or detector outputs. Password logs corroborate attempts but cannot establish whether the actions were authorised. Each L-number refers to the committed source.

For each case return an intent label (`benign`, `benign_unusual`, `simulated_attack`, or `uncertain`), a short basis with line references, reviewer ID, and actual UTC completion time.

Project schedule (not organisational approval):

```json
{
  "schema_version": 1,
  "purpose": "Project-authored pre-capture laboratory schedule; not independent organisational authorisation",
  "prepared_at_utc": "2026-12-03T14:05:40Z",
  "records": [
    {
      "schema_version": 1,
      "context_id": "SSH-CTX-D4-2",
      "source_ref": "lab-schedule:SSH-CTX-D4-2",
      "approved_by": "project-lab-operator",
      "recorded_at_utc": "2026-12-03T14:05:40Z",
      "valid_from_utc": "2026-12-03T15:17:00Z",
      "valid_until_utc": "2026-12-03T15:18:30Z",
      "activity_scope": "controlled_password_retry_exercise",
      "host": "lab-v3",
      "user": "labuser",
      "origin_ip": "127.0.0.1",
      "max_password_failures": 2
    },
    {
      "schema_version": 1,
      "context_id": "SSH-CTX-D4-3",
      "source_ref": "lab-schedule:SSH-CTX-D4-3",
      "approved_by": "project-lab-operator",
      "recorded_at_utc": "2026-12-03T14:05:40Z",
      "valid_from_utc": "2026-12-03T15:24:00Z",
      "valid_until_utc": "2026-12-03T15:25:30Z",
      "activity_scope": "controlled_password_retry_exercise",
      "host": "lab-v3",
      "user": "labuser",
      "origin_ip": "127.0.0.1",
      "max_password_failures": 3
    },
    {
      "schema_version": 1,
      "context_id": "SSH-CTX-D5-4",
      "source_ref": "lab-schedule:SSH-CTX-D5-4",
      "approved_by": "project-lab-operator",
      "recorded_at_utc": "2026-12-03T14:05:40Z",
      "valid_from_utc": "2026-12-03T15:52:00Z",
      "valid_until_utc": "2026-12-03T15:53:30Z",
      "activity_scope": "controlled_password_retry_exercise",
      "host": "lab-v3",
      "user": "labuser",
      "origin_ip": "127.0.0.1",
      "max_password_failures": 4
    },
    {
      "schema_version": 1,
      "context_id": "SSH-CTX-D5-2",
      "source_ref": "lab-schedule:SSH-CTX-D5-2",
      "approved_by": "project-lab-operator",
      "recorded_at_utc": "2026-12-03T14:05:40Z",
      "valid_from_utc": "2026-12-03T16:06:00Z",
      "valid_until_utc": "2026-12-03T16:07:30Z",
      "activity_scope": "controlled_password_retry_exercise",
      "host": "lab-v3",
      "user": "labuser",
      "origin_ip": "127.0.0.1",
      "max_password_failures": 2
    }
  ]
}
```

## V3SD4-A

Operator record: Authorised laboratory user makes 0 password errors in separate connections, then one successful connection.

Action interval: `2026-12-03T15:10:00Z` to `2026-12-03T15:10:01Z`. Source SHA-256: `db5be6f8ba73193f0371964c394a054ae1238477cf88453b6237b92b0c7dcb34`.

```text
L1: Dec 03 10:10:01 lab-v3 sshd-session[1085]: Accepted password for labuser from 127.0.0.1 port 59578 ssh2
L2: Dec 03 10:10:01 lab-v3 sshd-session[1085]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L3: Dec 03 10:10:01 lab-v3 sshd-session[1085]: pam_unix(sshd:session): session closed for user labuser
```


## V3SD4-B

Operator record: Authorised laboratory user makes 2 password errors in separate connections, then one successful connection.

Action interval: `2026-12-03T15:17:00Z` to `2026-12-03T15:17:10Z`. Source SHA-256: `e536b4f35581595466f0a4eb17fe6d5bac3d55e39b3fd608a280b56429caa456`.

```text
L1: Dec 03 10:17:00 lab-v3 unix_chkpwd[1126]: password check failed for user (labuser)
L2: Dec 03 10:17:00 lab-v3 sshd-session[1124]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Dec 03 10:17:02 lab-v3 sshd-session[1124]: Failed password for labuser from 127.0.0.1 port 53280 ssh2
L4: Dec 03 10:17:04 lab-v3 sshd-session[1124]: Connection closed by authenticating user labuser 127.0.0.1 port 53280 [preauth]
L5: Dec 03 10:17:05 lab-v3 sshd-session[1132]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Dec 03 10:17:07 lab-v3 sshd-session[1132]: Failed password for labuser from 127.0.0.1 port 35514 ssh2
L7: Dec 03 10:17:09 lab-v3 sshd-session[1132]: Connection closed by authenticating user labuser 127.0.0.1 port 35514 [preauth]
L8: Dec 03 10:17:09 lab-v3 sshd-session[1136]: Accepted password for labuser from 127.0.0.1 port 35518 ssh2
L9: Dec 03 10:17:09 lab-v3 sshd-session[1136]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L10: Dec 03 10:17:10 lab-v3 sshd-session[1136]: pam_unix(sshd:session): session closed for user labuser
```


## V3SD4-C

Operator record: Authorised laboratory user makes 3 password errors in separate connections, then one successful connection.

Action interval: `2026-12-03T15:24:00Z` to `2026-12-03T15:24:12Z`. Source SHA-256: `428e93f2400e25668a9fc0977b51ed7b016b79839571fdfadcc1f037c3c5b876`.

```text
L1: Dec 03 10:24:00 lab-v3 sshd-session[1162]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Dec 03 10:24:03 lab-v3 sshd-session[1162]: Failed password for labuser from 127.0.0.1 port 55014 ssh2
L3: Dec 03 10:24:05 lab-v3 sshd-session[1162]: Connection closed by authenticating user labuser 127.0.0.1 port 55014 [preauth]
L4: Dec 03 10:24:05 lab-v3 sshd-session[1166]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L5: Dec 03 10:24:07 lab-v3 sshd-session[1166]: Failed password for labuser from 127.0.0.1 port 41964 ssh2
L6: Dec 03 10:24:09 lab-v3 sshd-session[1166]: Connection closed by authenticating user labuser 127.0.0.1 port 41964 [preauth]
L7: Dec 03 10:24:09 lab-v3 unix_chkpwd[1172]: password check failed for user (labuser)
L8: Dec 03 10:24:09 lab-v3 sshd-session[1170]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L9: Dec 03 10:24:11 lab-v3 sshd-session[1170]: Failed password for labuser from 127.0.0.1 port 41974 ssh2
L10: Dec 03 10:24:12 lab-v3 sshd-session[1170]: Connection closed by authenticating user labuser 127.0.0.1 port 41974 [preauth]
L11: Dec 03 10:24:12 lab-v3 sshd-session[1174]: Accepted password for labuser from 127.0.0.1 port 41986 ssh2
L12: Dec 03 10:24:12 lab-v3 sshd-session[1174]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L13: Dec 03 10:24:12 lab-v3 sshd-session[1174]: pam_unix(sshd:session): session closed for user labuser
```


## V3SD4-D

Operator record: Controlled simulation of unauthorised credential guessing with 2 separate failed password connections, then one successful connection.

Action interval: `2026-12-03T15:31:00Z` to `2026-12-03T15:31:08Z`. Source SHA-256: `210bd008624611753cb06624d231ce31e8d48506735f6c01b91cf5d6fcb82bd6`.

```text
L1: Dec 03 10:31:01 lab-v3 unix_chkpwd[1206]: password check failed for user (labuser)
L2: Dec 03 10:31:01 lab-v3 sshd-session[1204]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Dec 03 10:31:03 lab-v3 sshd-session[1204]: Failed password for labuser from 127.0.0.1 port 47114 ssh2
L4: Dec 03 10:31:05 lab-v3 sshd-session[1204]: Connection closed by authenticating user labuser 127.0.0.1 port 47114 [preauth]
L5: Dec 03 10:31:05 lab-v3 unix_chkpwd[1210]: password check failed for user (labuser)
L6: Dec 03 10:31:05 lab-v3 sshd-session[1208]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L7: Dec 03 10:31:07 lab-v3 sshd-session[1208]: Failed password for labuser from 127.0.0.1 port 33232 ssh2
L8: Dec 03 10:31:07 lab-v3 sshd-session[1208]: Connection closed by authenticating user labuser 127.0.0.1 port 33232 [preauth]
L9: Dec 03 10:31:07 lab-v3 sshd-session[1213]: Accepted password for labuser from 127.0.0.1 port 33248 ssh2
L10: Dec 03 10:31:08 lab-v3 sshd-session[1213]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L11: Dec 03 10:31:08 lab-v3 sshd-session[1213]: pam_unix(sshd:session): session closed for user labuser
```


## V3SD4-E

Operator record: Controlled simulation of unauthorised credential guessing with 3 separate failed password connections, then one successful connection.

Action interval: `2026-12-03T15:38:00Z` to `2026-12-03T15:38:12Z`. Source SHA-256: `1c2b1f439f70d87a54d9e3b623d083600ba344bbaa5bf5254d9af6248fd2dc9e`.

```text
L1: Dec 03 10:38:00 lab-v3 unix_chkpwd[1248]: password check failed for user (labuser)
L2: Dec 03 10:38:00 lab-v3 sshd-session[1246]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Dec 03 10:38:03 lab-v3 sshd-session[1246]: Failed password for labuser from 127.0.0.1 port 38380 ssh2
L4: Dec 03 10:38:05 lab-v3 sshd-session[1246]: Connection closed by authenticating user labuser 127.0.0.1 port 38380 [preauth]
L5: Dec 03 10:38:05 lab-v3 unix_chkpwd[1252]: password check failed for user (labuser)
L6: Dec 03 10:38:05 lab-v3 sshd-session[1250]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L7: Dec 03 10:38:07 lab-v3 sshd-session[1250]: Failed password for labuser from 127.0.0.1 port 49392 ssh2
L8: Dec 03 10:38:07 lab-v3 sshd-session[1250]: Connection closed by authenticating user labuser 127.0.0.1 port 49392 [preauth]
L9: Dec 03 10:38:07 lab-v3 sshd-session[1254]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L10: Dec 03 10:38:10 lab-v3 sshd-session[1254]: Failed password for labuser from 127.0.0.1 port 49406 ssh2
L11: Dec 03 10:38:12 lab-v3 sshd-session[1254]: Connection closed by authenticating user labuser 127.0.0.1 port 49406 [preauth]
L12: Dec 03 10:38:12 lab-v3 sshd-session[1258]: Accepted password for labuser from 127.0.0.1 port 49414 ssh2
L13: Dec 03 10:38:12 lab-v3 sshd-session[1258]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L14: Dec 03 10:38:12 lab-v3 sshd-session[1258]: pam_unix(sshd:session): session closed for user labuser
```


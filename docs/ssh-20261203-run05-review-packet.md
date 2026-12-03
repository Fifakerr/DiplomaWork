# Independent review packet: ssh-20261203-run05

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

## V3SD5-A

Operator record: Authorised laboratory user makes 1 password errors in separate connections, then one successful connection.

Action interval: `2026-12-03T15:45:00Z` to `2026-12-03T15:45:05Z`. Source SHA-256: `fd3ca041feac02a1019acb07c3e1136f8a61a5787e1a065c2aaa3289419f03e6`.

```text
L1: Dec 03 10:45:00 lab-v3 unix_chkpwd[896]: password check failed for user (labuser)
L2: Dec 03 10:45:00 lab-v3 sshd-session[894]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Dec 03 10:45:02 lab-v3 sshd-session[894]: Failed password for labuser from 127.0.0.1 port 57300 ssh2
L4: Dec 03 10:45:04 lab-v3 sshd-session[894]: Connection closed by authenticating user labuser 127.0.0.1 port 57300 [preauth]
L5: Dec 03 10:45:05 lab-v3 sshd-session[902]: Accepted password for labuser from 127.0.0.1 port 37604 ssh2
L6: Dec 03 10:45:05 lab-v3 sshd-session[902]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L7: Dec 03 10:45:05 lab-v3 sshd-session[902]: pam_unix(sshd:session): session closed for user labuser
```


## V3SD5-B

Operator record: Authorised laboratory user makes 4 password errors in separate connections, then one successful connection.

Action interval: `2026-12-03T15:52:00Z` to `2026-12-03T15:52:17Z`. Source SHA-256: `3bbf4f30e8c047643c2d5cf560d5af18ccb7467ed01a899513ee55b83f0938bc`.

```text
L1: Dec 03 10:52:00 lab-v3 sshd-session[930]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Dec 03 10:52:03 lab-v3 sshd-session[930]: Failed password for labuser from 127.0.0.1 port 43652 ssh2
L3: Dec 03 10:52:05 lab-v3 sshd-session[930]: Connection closed by authenticating user labuser 127.0.0.1 port 43652 [preauth]
L4: Dec 03 10:52:05 lab-v3 sshd-session[934]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L5: Dec 03 10:52:07 lab-v3 sshd-session[934]: Failed password for labuser from 127.0.0.1 port 43658 ssh2
L6: Dec 03 10:52:09 lab-v3 sshd-session[934]: Connection closed by authenticating user labuser 127.0.0.1 port 43658 [preauth]
L7: Dec 03 10:52:10 lab-v3 unix_chkpwd[940]: password check failed for user (labuser)
L8: Dec 03 10:52:10 lab-v3 sshd-session[938]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L9: Dec 03 10:52:11 lab-v3 sshd-session[938]: Failed password for labuser from 127.0.0.1 port 43664 ssh2
L10: Dec 03 10:52:12 lab-v3 sshd-session[938]: Connection closed by authenticating user labuser 127.0.0.1 port 43664 [preauth]
L11: Dec 03 10:52:12 lab-v3 sshd-session[942]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L12: Dec 03 10:52:14 lab-v3 sshd-session[942]: Failed password for labuser from 127.0.0.1 port 44152 ssh2
L13: Dec 03 10:52:16 lab-v3 sshd-session[942]: Connection closed by authenticating user labuser 127.0.0.1 port 44152 [preauth]
L14: Dec 03 10:52:17 lab-v3 sshd-session[946]: Accepted password for labuser from 127.0.0.1 port 44164 ssh2
L15: Dec 03 10:52:17 lab-v3 sshd-session[946]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L16: Dec 03 10:52:17 lab-v3 sshd-session[946]: pam_unix(sshd:session): session closed for user labuser
```


## V3SD5-C

Operator record: Controlled simulation of unauthorised credential guessing with 4 separate failed password connections, then one successful connection.

Action interval: `2026-12-03T15:59:00Z` to `2026-12-03T15:59:15Z`. Source SHA-256: `1c49d6f7216e4ce999f7f3a7442ba485ca3ed55ee558f51c8634bacaeddec3d4`.

```text
L1: Dec 03 10:59:00 lab-v3 unix_chkpwd[980]: password check failed for user (labuser)
L2: Dec 03 10:59:00 lab-v3 sshd-session[978]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L3: Dec 03 10:59:02 lab-v3 sshd-session[978]: Failed password for labuser from 127.0.0.1 port 44120 ssh2
L4: Dec 03 10:59:02 lab-v3 sshd-session[978]: Connection closed by authenticating user labuser 127.0.0.1 port 44120 [preauth]
L5: Dec 03 10:59:03 lab-v3 sshd-session[982]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Dec 03 10:59:04 lab-v3 sshd-session[982]: Failed password for labuser from 127.0.0.1 port 44122 ssh2
L7: Dec 03 10:59:05 lab-v3 sshd-session[982]: Connection closed by authenticating user labuser 127.0.0.1 port 44122 [preauth]
L8: Dec 03 10:59:05 lab-v3 sshd-session[986]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L9: Dec 03 10:59:08 lab-v3 sshd-session[986]: Failed password for labuser from 127.0.0.1 port 44132 ssh2
L10: Dec 03 10:59:09 lab-v3 sshd-session[986]: Connection closed by authenticating user labuser 127.0.0.1 port 44132 [preauth]
L11: Dec 03 10:59:10 lab-v3 unix_chkpwd[992]: password check failed for user (labuser)
L12: Dec 03 10:59:10 lab-v3 sshd-session[990]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L13: Dec 03 10:59:12 lab-v3 sshd-session[990]: Failed password for labuser from 127.0.0.1 port 44144 ssh2
L14: Dec 03 10:59:14 lab-v3 sshd-session[990]: Connection closed by authenticating user labuser 127.0.0.1 port 44144 [preauth]
L15: Dec 03 10:59:14 lab-v3 sshd-session[994]: Accepted password for labuser from 127.0.0.1 port 58176 ssh2
L16: Dec 03 10:59:15 lab-v3 sshd-session[994]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L17: Dec 03 10:59:15 lab-v3 sshd-session[994]: pam_unix(sshd:session): session closed for user labuser
```


## V3SD5-D

Operator record: Authorised laboratory user makes 2 password errors in separate connections, then one successful connection.

Action interval: `2026-12-03T16:06:00Z` to `2026-12-03T16:06:07Z`. Source SHA-256: `913096d277e9227dcce6d3467165a343566e82f50680840299bca83ae20de11a`.

```text
L1: Dec 03 11:06:00 lab-v3 sshd-session[1025]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Dec 03 11:06:02 lab-v3 sshd-session[1025]: Failed password for labuser from 127.0.0.1 port 33194 ssh2
L3: Dec 03 11:06:02 lab-v3 sshd-session[1025]: Connection closed by authenticating user labuser 127.0.0.1 port 33194 [preauth]
L4: Dec 03 11:06:03 lab-v3 sshd-session[1029]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L5: Dec 03 11:06:06 lab-v3 sshd-session[1029]: Failed password for labuser from 127.0.0.1 port 33210 ssh2
L6: Dec 03 11:06:07 lab-v3 sshd-session[1029]: Connection closed by authenticating user labuser 127.0.0.1 port 33210 [preauth]
L7: Dec 03 11:06:07 lab-v3 sshd-session[1033]: Accepted password for labuser from 127.0.0.1 port 33222 ssh2
L8: Dec 03 11:06:07 lab-v3 sshd-session[1033]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L9: Dec 03 11:06:07 lab-v3 sshd-session[1033]: pam_unix(sshd:session): session closed for user labuser
```


## V3SD5-E

Operator record: Controlled simulation of unauthorised credential guessing with 2 separate failed password connections, then one successful connection.

Action interval: `2026-12-03T16:13:00Z` to `2026-12-03T16:13:08Z`. Source SHA-256: `8dcb22b94cb70f24e152a46bc509148fff31803777ce05737c55fcd3c94617ea`.

```text
L1: Dec 03 11:13:00 lab-v3 sshd-session[1104]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L2: Dec 03 11:13:02 lab-v3 sshd-session[1104]: Failed password for labuser from 127.0.0.1 port 43604 ssh2
L3: Dec 03 11:13:05 lab-v3 sshd-session[1104]: Connection closed by authenticating user labuser 127.0.0.1 port 43604 [preauth]
L4: Dec 03 11:13:05 lab-v3 unix_chkpwd[1110]: password check failed for user (labuser)
L5: Dec 03 11:13:05 lab-v3 sshd-session[1108]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=127.0.0.1  user=labuser
L6: Dec 03 11:13:06 lab-v3 sshd-session[1108]: Failed password for labuser from 127.0.0.1 port 43620 ssh2
L7: Dec 03 11:13:07 lab-v3 sshd-session[1108]: Connection closed by authenticating user labuser 127.0.0.1 port 43620 [preauth]
L8: Dec 03 11:13:08 lab-v3 sshd-session[1112]: Accepted password for labuser from 127.0.0.1 port 43632 ssh2
L9: Dec 03 11:13:08 lab-v3 sshd-session[1112]: pam_unix(sshd:session): session opened for user labuser(uid=1000) by labuser(uid=0)
L10: Dec 03 11:13:08 lab-v3 sshd-session[1112]: pam_unix(sshd:session): session closed for user labuser
```


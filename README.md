# Development and Evaluation of a Hybrid AI/ML-Based Cyber Threat Detection Framework for SOC Operations

## First SSH prototype

This is a rules-only prototype using synthetic Linux/SSH authentication events. It does not use Wazuh, Zeek, Docker, a database, or ML.

Each input event has a unique `event_id`, a timezone-aware ISO 8601 `event_time`, `host`, `user`, and `event_type` (`password_failure` or `login_success`). The two deterministic UTC episodes are in `tests/fixtures/ssh_events.json`.

For each successful login, the rule finds password failures for the **same user and host** in the preceding **5 minutes**, including the start of the window and excluding the success timestamp. It alerts when there are **at least 3 failures**. A finding contains `evidence_event_ids` that resolve to the original input events, including the successful login. It is a review signal, not proof of an attack.

Run both tests from the project root in Windows PowerShell with Python 3 on `PATH`. The command skips WindowsApps aliases when choosing the interpreter:

```powershell
& (Get-Command python,python3 -All | Where-Object { $_.Source -notlike '*\WindowsApps\*' } | Select-Object -First 1 -ExpandProperty Source) -B -m unittest discover -s tests -v
```

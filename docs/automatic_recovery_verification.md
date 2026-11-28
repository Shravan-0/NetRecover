# Automatic Recovery Live Verification

Date: 2026-11-28
Project: `/home/sk/Desktop/Advance_Networking_project`
Topology: 5 OVS switches (`s1`–`s5`), 8 hosts, Ryu 4.34 / OpenFlow 1.3, control API `127.0.0.1:8765`

## Fault-injection results (MAIN POWER ON)

| Fault | Injection | Classified as | Outcome | Evidence |
| :--- | :--- | :--- | :--- | :--- |
| Link `s2-s3` | `/api/link {"action":"enable"}` | `link_failure` | RECOVERED | Alternate path installed, 56-pair sweep verified |
| Service `h2:8080` | `/api/service {"action":"enable"}` | `service_stopped` | RECOVERED | Service restarted and HTTP 200 confirmed |
| Process `h3:sleep-worker` | `/api/process {"action":"enable"}` | `process_failure` | RECOVERED | Exactly one namespace-verified PID restored |
| Controller `s1..s5` | `/api/controller {"action":"enable"}` | `controller_disconnection` | RECOVERED | Controllers restored to `tcp:127.0.0.1:6633` |
| Switch `s4` | `/api/switch {"action":"enable"}` | `switch_config_failure` | RECOVERED | `OpenFlow13` + correct controller after convergence window |
| Path `s3-s5` | `/api/path {"action":"enable"}` | `path_failure` | RECOVERED | OVS edge re-attached and verified |
| Config | `/api/fault {"id":"config","action":"enable"}` | `config_failure` | RECOVERED | `/tmp/service.conf` restored to `mode=ok`, HTTP 200 |

Safety gate: every attempt required `MAIN POWER: ON`; with `OFF`, detection still runs and execution is refused.

## Fixes applied

1. `recovery_executor.py` — provision `recovery.token` atomically (0600) when missing. Previously every attempt failed with “Recovery token unavailable”.
2. `dashboard.py` — allow enabling MAIN POWER on a fresh checkout where `logs/recovery_power.json` does not exist yet; damaged files still fail closed.
3. `classified_recovery.py` — switch/path verification timeout raised from 30 s to 90 s so STP convergence does not produce false FAILED results; restored config keeps the project owner so the dashboard can inject config faults again.
4. `topo_large.py` — path fault now detaches the `s3-s5` OVS ports (the old `ip link down` was immediately reverted by OVS and was never observable); `/tmp/service.conf` is prepared with project-owner write access at startup.
5. `link_state.py` — `set_link_fault` generalised from `s2-s3` to any switch pair.
6. `runtime_recovery.py` — controller verification resolves relative Ryu launch paths (the documented quickstart) before comparing, so automatic recovery is not blocked when Ryu is started as `.venv-ryu39/bin/ryu-manager`.

## Regression suite

```bash
/home/sk/Desktop/faultrecovery/.ryu39/bin/python safe_test_runner.py
# Ran 279 tests ... OK (skipped=1)
```

## Runtime commands used

```bash
# Controller (absolute paths are what ControllerManager verifies)
/home/sk/Desktop/Advance_Networking_project/.venv-ryu39/bin/python \
  /home/sk/Desktop/Advance_Networking_project/.venv-ryu39/bin/ryu-manager \
  --ofp-listen-host 127.0.0.1 --ofp-tcp-listen-port 6633 ryu.app.simple_switch_stp_13

# Dashboard
/home/sk/Desktop/faultrecovery/.ryu39/bin/gunicorn --chdir /home/sk/Desktop/Advance_Networking_project \
  --workers 1 --bind 127.0.0.1:5000 --timeout 60 dashboard:app

# Detector
/home/sk/Desktop/faultrecovery/.ryu39/bin/python /home/sk/Desktop/Advance_Networking_project/detect_service.py

# Topology (normally through the restricted helper)
sudo /usr/local/sbin/acn-network-control start
```

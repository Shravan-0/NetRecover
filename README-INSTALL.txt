NetRecover recovery updates

Contents:
- recovery_verification.py: never truncates a connectivity sweep when the convergence deadline expires mid-sweep. Every result is a complete 56-pair sweep.
- detect_service.py: enables the existing guarded service_stopped -> restart_service policy in addition to switch_config_failure. The global recovery gate remains authoritative.
- watchdog.py: supervises detector-owned service restart attempts from recovery_status.json. It does NOT bypass SQLite claims, token validation, or the recovery power gate.
- tests: regression coverage for complete connectivity sweeps and watchdog recovery supervision.

Install from the project root:
  unzip -o /path/to/netrecover-recovery-updates.zip -d ~/Desktop/faultrecovery

Run focused tests:
  cd ~/Desktop/faultrecovery
  .ryu39/bin/python -m unittest -v test_recovery_verification test_service_recovery test_watchdog test_dashboard_watchdog

Then inspect:
  cat logs/recovery_power.json
  .ryu39/bin/python -m unittest -v test_recovery_verification test_service_recovery test_watchdog

IMPORTANT:
- These are source changes and offline/unit-test results, NOT proof of live recovery.
- Keep recovery_power.json OFF until preflight and controlled live test approval.
- Service restart is implemented through the existing guarded /api/recovery/service route; detector now allows service_stopped to reach it.
- Watchdog is supervisor/delegator, not a second recovery executor. The detector remains the single authority for SQLite claims and gated recovery.
- The s4 connectivity issue was caused by a time deadline truncating an in-progress 56-pair sweep. The fix completes the current sweep and only applies the deadline before another sweep.

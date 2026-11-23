NetRecover fallback update
==========================

Updated modules:
- recovery_executor.py: on an explicit FAILED recovery result, dispatches the
  existing fault-specific API DISABLE action for that classification, then
  checks the component status and waits for fresh independent whole-network
  health verification. Transport timeouts/ambiguous outcomes do not trigger a
  fallback retry.
- recovery_history.py: records FALLBACK_RECOVERED as a distinct terminal state
  and marks it verified only when fallback verification succeeds.
- system_health.py: treats a verified FALLBACK_RECOVERED incident as a
  successfully mitigated incident in the monitor summary.

Safety behaviour:
- Fallback is attempted only while the normal recovery execution still holds
  its durable incident claim and Main Power execution permit.
- Fallback is classification-specific; it invokes only that fault control's
  existing DISABLE endpoint.
- Fallback is not considered successful from the command response alone.
  Component status and fresh independent whole-network health must pass.
- An ambiguous timeout does not trigger fallback because the original action
  may already have executed.

This archive is a source-code update, not a live deployment. Do not replace
files while NetRecover services are running. Review the deployment instructions
and run the project tests before deploying.

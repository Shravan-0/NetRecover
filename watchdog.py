#!/usr/bin/env python3
"""Read-only NetRecover service watchdog.

Observes the existing h2 health endpoint and detector freshness.
It never signals processes, injects faults, or invokes recovery APIs.
"""
import argparse
import fcntl
import json
import time
import urllib.error
import urllib.request

from datetime import datetime, timezone
from pathlib import Path

from common import DETECTION_STATUS_FILE
from recovery_history import atomic_json

BASE = Path(__file__).resolve().parent
HEALTH_URL = "http://127.0.0.1:8765/api/health-probe"
STATE_FILE = BASE / "logs" / "watchdog_state.json"
EVENT_FILE = BASE / "logs" / "watchdog_events.jsonl"
RECOVERY_FILE = BASE / "logs" / "recovery_status.json"
DETECTOR_FILE = Path(DETECTION_STATUS_FILE)
DETECTOR_MAX_AGE = 15


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def read_json(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError, json.JSONDecodeError):
        return None


def probe_service(url=HEALTH_URL, timeout=3):
    try:
        response = urllib.request.urlopen(url, timeout=timeout)
    except urllib.error.HTTPError as exc:
        response = exc
    except (urllib.error.URLError, TimeoutError, OSError):
        return {"reachable": False, "healthy": False, "http_status": None}

    try:
        with response:
            payload = json.loads(response.read().decode("utf-8"))
            valid_target = isinstance(payload, dict) and payload.get("target") == "h2:8080"
            healthy = (
                valid_target
                and response.status == 200
                and payload.get("healthy") is True
                and str(payload.get("http_status")) == "200"
            )
            return {
                "reachable": True,
                "healthy": bool(healthy),
                "http_status": response.status,
                "target": payload.get("target") if isinstance(payload, dict) else None,
                "service_pids": payload.get("service_pids", []) if isinstance(payload, dict) else [],
            }
    except (OSError, ValueError, json.JSONDecodeError):
        return {"reachable": False, "healthy": False, "http_status": None}


def detector_is_fresh(detector, now=None, max_age=DETECTOR_MAX_AGE):
    if not isinstance(detector, dict) or detector.get("engine") != "detect_service":
        return False
    if detector.get("observe_error") is True:
        return False

    stamp = detector.get("checked_at")
    if not isinstance(stamp, str):
        return False
    try:
        checked = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
        if checked.tzinfo is None:
            return False
        current = now or datetime.now(timezone.utc)
        age = (current - checked).total_seconds()
        return 0 <= age <= max_age
    except (TypeError, ValueError):
        return False


def evaluate(service, detector, now=None):
    """Return HEALTHY, UNHEALTHY, or UNKNOWN; never infer health from old data."""
    if not detector_is_fresh(detector, now=now):
        return "UNKNOWN"
    if not isinstance(service, dict):
        return "UNKNOWN"
    if service.get("healthy") is True:
        return "HEALTHY"
    if service.get("healthy") is False:
        return "UNHEALTHY"
    return "UNKNOWN"


def append_event(event, path=EVENT_FILE):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        fcntl.flock(stream.fileno(), fcntl.LOCK_EX)
        try:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
            stream.flush()
        finally:
            fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def recovery_supervision(recovery_path=RECOVERY_FILE):
    """Expose detector-owned service-restart progress without bypassing its gate/claims."""
    data = read_json(recovery_path) or {}
    attempts = data.get("active_attempts", [])
    if not isinstance(attempts, list):
        attempts = []
    matches = [item for item in attempts
               if isinstance(item, dict)
               and item.get("classification") == "service_stopped"]
    if not matches:
        return {"owner": "detect_service", "state": "IDLE", "recovery_triggered": False}
    latest = matches[-1]
    status = latest.get("recovery_status", latest.get("status", "UNKNOWN"))
    return {
        "owner": "detect_service",
        "state": status,
        "incident_id": latest.get("incident_id"),
        "action": latest.get("recovery_action", latest.get("action")),
        "verified": latest.get("verified") is True,
        "recovery_triggered": status in ("RECOVERING", "RECOVERED"),
    }


def observe_once(service_probe=probe_service, detector_path=DETECTOR_FILE,
                 state_path=STATE_FILE, event_path=EVENT_FILE,
                 recovery_path=RECOVERY_FILE):
    service = service_probe()
    detector = read_json(detector_path)
    state = evaluate(service, detector)
    recovery = recovery_supervision(recovery_path)
    previous = read_json(state_path) or {}
    old_state = previous.get("state")

    snapshot = {
        "state": state,
        "observed_at": utc_now(),
        "service": service,
        "detector_fresh": detector_is_fresh(detector),
        "mode": "OBSERVE_ONLY",
        "mode": "DETECTOR_SUPERVISED",
        "recovery": recovery,
        "recovery_triggered": recovery["recovery_triggered"],
    }

    if old_state != state:
        event = {
            "event": "WATCHDOG_STATE_TRANSITION",
            "from": old_state,
            "to": state,
            "recorded_at": snapshot["observed_at"],
            "service": service,
            "detector_fresh": snapshot["detector_fresh"],
            "mode": "DETECTOR_SUPERVISED",
            "recovery": recovery,
            "recovery_triggered": recovery["recovery_triggered"],
        }
        append_event(event, event_path)

    atomic_json(state_path, snapshot)
    return snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="Perform one observation and exit")
    parser.add_argument("--interval", type=float, default=5.0)
    args = parser.parse_args()

    if args.interval < 1:
        parser.error("--interval must be at least 1 second")

    print("[WATCHDOG] Detector-supervised mode; recovery remains claim- and gate-controlled.", flush=True)
    while True:
        result = observe_once()
        print(
            "[WATCHDOG] state=%s detector_fresh=%s recovery_state=%s"
            % (result["state"], result["detector_fresh"], result["recovery"]["state"]),
            flush=True,
        )
        if args.once:
            return
        time.sleep(args.interval)


if __name__ == "__main__":
    main()

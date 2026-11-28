#!/usr/bin/env python3
"""One-shot fault dashboard table.

Reads the operator API and the topology fault controls, then prints a compact
table suitable for a demo or `watch`. Standard library only.
"""
import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

DASH = "http://127.0.0.1:5000"
API = "http://127.0.0.1:8765"

# (label, status URL, classification, state key)
FAULTS = (
    ("Link s2-s3", API + "/api/link/status", "link_failure", "state"),
    ("Switch s4", API + "/api/switch/status", "switch_config_failure", "state"),
    ("Service h2:8080", API + "/api/service/status", "service_stopped", "state"),
    ("Process h3", API + "/api/process/status", "process_failure", "state"),
    ("Controller", API + "/api/controller/status", "controller_disconnection", "state"),
    ("Path s3-s5", API + "/api/path/status", "path_failure", "state"),
    ("Config", DASH + "/api/config/status", "config_failure", "state"),
)


def get(url, timeout=4):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return {}


def stamp(value):
    if not value:
        return "-"
    try:
        return datetime.fromisoformat(value).astimezone(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return "-"


def main():
    status = get(DASH + "/api/status", timeout=6)
    detection = status.get("detection") or {}
    power = status.get("power") or {}
    active = {item.get("classification"): item for item in detection.get("active") or []}

    last_detected = {}
    for item in status.get("faults") or []:
        label = item.get("classification")
        if label in active:
            continue
        old = last_detected.get(label)
        if old is None or (item.get("detected_at") or "") > (old.get("detected_at") or ""):
            last_detected[label] = item
    last_detected.update(active)

    last_recovery = {}
    for attempt in (status.get("recovery") or {}).get("attempts") or []:
        label = attempt.get("classification")
        if label not in last_recovery or (attempt.get("completed_at") or "") > (
                last_recovery[label].get("completed_at") or ""):
            last_recovery[label] = attempt

    header = ("FAULT", "INJECTED", "DETECTED", "LAST DETECTED (UTC)", "RECOVERY")
    rows = []
    for name, url, classification, state_key in FAULTS:
        payload = get(url)
        injected = "YES" if payload.get(state_key) in ("fault", "down") else "no"
        detected = "YES" if classification in active else "no"
        event = last_detected.get(classification) or {}
        recovery = last_recovery.get(classification) or {}
        rows.append((
            name,
            injected,
            detected,
            stamp(event.get("detected_at")),
            recovery.get("recovery_status") or recovery.get("status") or "-",
        ))

    widths = [max(len(header[i]), *(len(row[i]) for row in rows)) for i in range(5)]
    line = "  ".join(header[i].ljust(widths[i]) for i in range(5))
    print(line)
    print("-" * len(line))
    for row in rows:
        print("  ".join(row[i].ljust(widths[i]) for i in range(5)))

    try:
        age = (datetime.now(timezone.utc)
               - datetime.fromisoformat(detection.get("checked_at"))).total_seconds()
    except (TypeError, ValueError):
        age = 999
    if power.get("in_flight"):
        detector = "recovery running"
    elif detection.get("engine") == "detect_service" and age <= 15:
        detector = "live"
    else:
        detector = "stale"

    print()
    print("MAIN POWER: %s   Detector: %s   Active incidents: %d   Checked: %s" % (
        power.get("state", "UNKNOWN"),
        detector,
        detection.get("detected_count", 0),
        stamp(detection.get("checked_at")),
    ))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)

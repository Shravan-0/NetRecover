import sqlite3
import json
import urllib.request
import urllib.error
from datetime import datetime

BASE = "http://127.0.0.1:8765"

FAULTS = {
    "link_failure": ("Link failure (s2-s3)", "link"),
    "path_failure": ("Path failure (s3-s5)", "path"),
    "process_failure": ("Worker process (h3)", "process"),
    "service_stopped": ("Health service (h2)", "service"),
    "config_failure": ("Service configuration", "config"),
    "switch_config_failure": ("Switch configuration (s4)", "switch"),
    "controller_disconnection": ("Controller disconnection", "controller"),
}


def clock(value):
    if not value:
        return "--:--:--"
    try:
        return datetime.fromisoformat(
            value.replace("Z", "+00:00")
        ).strftime("%H:%M:%S")
    except (ValueError, TypeError):
        return str(value)[11:19]


def api_status(endpoint):
    try:
        req = urllib.request.Request(
            f"{BASE}/api/{endpoint}/status",
            headers={"Accept": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=4) as response:
            return json.loads(response.read())
    except Exception:
        return None


# Read historical incidents
db = sqlite3.connect("logs/recovery_history.sqlite3")
db.row_factory = sqlite3.Row

history = {}

for row in db.execute("SELECT data FROM incidents ORDER BY rowid"):
    try:
        x = json.loads(row["data"])
        kind = x.get("classification")
        if kind in FAULTS:
            history.setdefault(kind, []).append(x)
    except (ValueError, TypeError):
        continue

# Collect current runtime state
runtime = {
    kind: api_status(endpoint)
    for kind, (_, endpoint) in FAULTS.items()
}

# Controller status also provides evidence of s4 configuration
# even when the separate switch observation is temporarily blocked.
controller = runtime.get("controller") or {}
controllers = controller.get("controllers", {})
s4_target = controllers.get("s4")

switch_bad = (
    isinstance(s4_target, str)
    and s4_target != "tcp:127.0.0.1:6633"
)

print("\n========== NETRECOVER FAULT STATUS ==========\n")

headers = [
    "FAULT", "FIRST SEEN", "LAST SEEN",
    "ACTIVE NOW", "RESULT", "VERIFIED"
]

rows = []

for kind, (name, endpoint) in FAULTS.items():

    incidents = history.get(kind, [])
    incidents.sort(
        key=lambda x: x.get("detected_at") or ""
    )

    first = incidents[0] if incidents else {}
    latest = incidents[-1] if incidents else {}

    data = runtime.get(kind)

    # Determine actual current state from runtime API.
    active = None

    if data is not None:
        if data.get("ok") is True:

            if kind == "link_failure":
                active = data.get("state") == "down"
  
            elif kind == "switch_config_failure":
                active = switch_bad

            else:
                active = data.get("state") == "fault"

    # Preserve historical evidence when observation is unavailable.
    if active is None:
        if kind == "switch_config_failure" and switch_bad:
            active = True
        elif latest.get("active") is True:
            active = True

    if active is True:
        active_text = "YES"
    elif active is False:
        active_text = "NO"
    else:
        active_text = "UNKNOWN"

    status = latest.get(
        "recovery_status",
        latest.get("status", "UNKNOWN")
    )

    verified = latest.get("verified") is True

    if status == "RECOVERED" and verified:
        result = "RECOVERED"
    elif status in ("FAILED", "UNVERIFIED", "RECOVERING"):
        result = status
    elif active is True:
        result = "ACTIVE / DETECTED"
    else:
        result = "DETECTED / CLASSIFIED"

    rows.append([
        name,
        clock(first.get("detected_at")),
        clock(latest.get("last_seen_at")),
        active_text,
        result,
        "YES" if verified else "NO"
    ])

widths = [
    max(len(headers[i]), *(len(str(r[i])) for r in rows))
    for i in range(len(headers))
]

fmt = " | ".join("{:<" + str(w) + "}" for w in widths)

print(fmt.format(*headers))
print("-+-".join("-" * w for w in widths))

for row in rows:
    print(fmt.format(*row))

print("\n========== SUMMARY ==========")

active_count = sum(r[3] == "YES" for r in rows)
unknown_count = sum(r[3] == "UNKNOWN" for r in rows)

print(f"Total fault types: {len(FAULTS)}")
print(f"Currently active:  {active_count}")
print(f"Unknown state:     {unknown_count}")
print(f"Inactive:          {7 - active_count - unknown_count}")

print("\nRuntime state takes priority over historical incident state.")
print("UNKNOWN means runtime observation was unavailable.")

db.close()

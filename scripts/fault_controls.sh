#!/usr/bin/env bash
# Inject or clear every fault domain exposed by the dashboard.
set -euo pipefail

API="http://127.0.0.1:8765"
DASH="http://127.0.0.1:5000"
ACTION="${1:-}"

usage() {
    echo "Usage: $0 {enable-all|disable-all}" >&2
    exit 2
}

[[ $# -eq 1 ]] || usage

case "$ACTION" in
    enable-all)
        # Order: independent domains first, controller last so the API remains
        # reachable while each injection is applied.
        for fault in link switch service process path; do
            printf '%-10s ' "$fault"
            curl -sS -X POST "$API/api/$fault" -H 'Content-Type: application/json' \
                -d '{"action":"enable"}'
            echo
        done
        printf '%-10s ' config
        curl -sS -X POST "$DASH/api/fault" -H 'Content-Type: application/json' \
            -d '{"id":"config","action":"enable"}'
        echo
        printf '%-10s ' controller
        curl -sS -X POST "$API/api/controller" -H 'Content-Type: application/json' \
            -d '{"action":"enable"}'
        echo
        ;;
    disable-all)
        while IFS= read -r fault; do
            printf '%-10s ' "$fault"
            curl -sS -X POST "$API/api/$fault" -H 'Content-Type: application/json' \
                -d '{"action":"disable"}'
            echo
        done <<'FAULTS'
link
switch
service
process
path
controller
FAULTS
        printf '%-10s ' config
        curl -sS -X POST "$DASH/api/fault" -H 'Content-Type: application/json' \
            -d '{"id":"config","action":"disable"}'
        echo
        ;;
    *)
        usage
        ;;
esac

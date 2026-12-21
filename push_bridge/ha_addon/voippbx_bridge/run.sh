#!/bin/sh
set -eu
option() { jq -r --arg key "$1" '.[$key] // ""' /data/options.json; }
export RELAY_URL="$(option relay_url)"
export ACCOUNT_ID="$(option account_id)"
export ROUTE_TOKEN="$(option route_token)"
export WAKE_SECRET="$(option wake_secret)"
export ALERT_ROUTE_TOKEN="$(option alert_route_token)"
export ALERT_WAKE_SECRET="$(option alert_wake_secret)"
export BRIDGE_SECRET="$(option bridge_secret)"
export MAX_AUTH_FAILURES="$(option max_auth_failures)"
export WAKE_HOLD_SECONDS="$(option wake_hold_seconds)"
if [ -f /config/voippbx-bridge.json ]; then
    export BRIDGE_CONFIG=/config/voippbx-bridge.json
fi
exec /push-bridge

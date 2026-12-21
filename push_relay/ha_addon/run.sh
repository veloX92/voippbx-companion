#!/bin/sh
set -eu
option() { jq -r --arg key "$1" 'if .[$key] == null then "" else .[$key] end' /data/options.json; }
export RELAY_TOKEN_KEY="$(option relay_token_key)"
export RELAY_PREVIOUS_TOKEN_KEY="$(option relay_previous_token_key)"
export ENROLL_APP_KEY="$(option enroll_app_key)"
export ENROLL_BUNDLE_IDS="$(option enroll_bundle_ids)"
export TRUST_CLOUDFLARE_IP="$(option trust_cloudflare_ip)"
export TRUST_CLOUDFLARE_PROXY_CIDRS="$(option trust_cloudflare_proxy_cidrs)"
export DRY_RUN_MODE="$(option dry_run_mode)"
export APNS_KEY_ID="$(option apns_key_id)"
export APNS_TEAM_ID="$(option apns_team_id)"
export APNS_KEY_BASE64="$(option apns_key_base64)"
export FCM_SERVICE_ACCOUNT_BASE64="$(option fcm_service_account_base64)"
exec /push-relay

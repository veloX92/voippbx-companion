# Asterisk and FreePBX

Install [voippbx-wake](voippbx-wake) as `/var/lib/asterisk/agi-bin/voippbx-wake.agi` and make it executable by the Asterisk service account (`chmod 750`, `chown asterisk:asterisk`). It uses only Python 3's standard library.

## Option A: Direct to Push Relay (No Docker required)

1. Open **Settings → Push Setup** in VoipPBX, tap **Enroll Device**, and copy the **FreePBX / Asterisk** JSON into `/etc/voippbx-wake.json` (`chmod 600`, `chown asterisk:asterisk`):

```json
{
  "relayUrl": "https://relay.example.com",
  "sendCallerMetadata": false,
  "accounts": {
    "REPLACE_ACCOUNT_ID": {
      "routeToken": "vpbx_rt_replace",
      "wakeSecret": "replace",
      "alertRouteToken": "vpbx_rt_alert_optional",
      "alertWakeSecret": "replace_optional"
    }
  }
}
```

Set `"sendCallerMetadata": true` only if you want caller number and name included in push wake payloads.

## Option B: Via LAN `push_bridge`

If you already run `push_bridge` on your LAN, put the bridge URL and secret in `/etc/voippbx-wake.json` instead:

```json
{"bridgeUrl":"http://192.0.2.20:8081","bridgeSecret":"replace-with-lan-hook-secret"}
```

## FreePBX / Asterisk Dialplan

Add this subroutine to `extensions_custom.conf`. Replace the account ID with the value from Push Setup.

```asterisk
[voippbx-wake]
exten => s,1,AGI(voippbx-wake.agi,REPLACE_ACCOUNT_ID)
 same => n,Return()
```

Call `Gosub(voippbx-wake,s,1)` from the inbound dialplan before dialing the handset. In FreePBX, use a custom inbound context and continue to the usual destination after the subroutine. Reload the dialplan. Ensure the handset registration arrives before its branch is dialed. A ring group may need a short retry or a push-aware proxy so a closed contact does not fail immediately.

To propagate cancellation from ARI or another channel lifecycle integration, invoke `voippbx-wake.agi` with `cancel_call` (or POST `cancel_call` with the same account ID and Asterisk channel unique ID). The AGI uses `agi_uniqueid` as the wake Call-ID.

For a smoke test, run the script directly or trigger a test inbound route and verify the relay accepts the wake and the handset rings after REGISTER.

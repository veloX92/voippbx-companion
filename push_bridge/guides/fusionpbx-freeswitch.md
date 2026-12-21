# FusionPBX and FreeSWITCH

Install the [HTTP helper](voippbx-wake) at `/usr/local/bin/voippbx-wake`, install [voippbx-wake.lua](voippbx-wake.lua) in the FreeSWITCH scripts directory, and enable the Lua application. Give the service account read access to `/etc/voippbx-wake.json` and execute access to the helper.

```json
{"bridgeUrl":"http://192.0.2.20:8081","bridgeSecret":"replace-with-lan-hook-secret"}
```

Add this action before the handset's bridge action in your inbound dialplan or FusionPBX route. Replace the account ID and follow it with your normal handset destination.

```xml
<action application="lua" data="voippbx-wake.lua REPLACE_ACCOUNT_ID"/>
```

The script uses the SIP Call-ID when available, otherwise the FreeSWITCH channel UUID. Use the same identifier when your channel event integration sends `cancel_call`. Configure a ringing or retry window so FreeSWITCH can dial the new registration after wake. Preserve the caller number on the outbound B2BUA leg for handset-side correlation.

# VoipPBX Bridge

The bridge omits caller names and numbers by default. Only set `SEND_CALLER_METADATA=true` after obtaining permission to include them. The relay also strips these fields by default. Call and account identifiers are still required.

The MIT-licensed bridge accepts call webhooks on your LAN or watches one or more SIP registrations over UDP, TCP or TLS. It posts signed wake requests to your HTTPS relay. The bridge keeps SIP credentials local and sends the selected account ID, call ID and available caller details to the relay.

## Docker Compose

1. Open **Settings → Push Setup** in VoipPBX and enroll an enabled push account. Copy the Docker snippet into `.env` and set a random `BRIDGE_SECRET`. Set the same secret in your PBX webhook.
2. Copy `config.example.yaml` to `config.json` for SIP watcher or multi-line configuration. The example uses JSON syntax, which is also valid YAML. For a single webhook-only line, use `{}` in `config.json` and supply the route via `.env`.
3. Run `docker compose up -d voippbx-bridge`. Check `GET http://BRIDGE_LAN_IP:8081/healthz` for HTTP 204. Compose binds to loopback by default. Set `BRIDGE_BIND_IP` to your private host IP for a PBX on another machine and restrict access to that PBX.
4. Send an `incoming_call` webhook and expect HTTP 204. Test cancellation using the same account and call ID. Use the standard APNs route for iOS cancellation, MWI and alerts.

The webhook accepts `accountId`, `callId`, `callerNumber`, `callerName`, optional `sipCallId` and `event` at `POST /hook/incoming`. Set `X-Bridge-Secret` if configured. Use the actual handset-side SIP Call-ID where your PBX exposes it. When a B2BUA changes the Call-ID, include the handset-side ID in `sipCallId` on the wake and cancel requests when available. The handset uses this exact ID for cancellation matching. A unique caller number can reconcile a live wake with an incoming leg, but cancellation requires a matching ID or a SIP CANCEL from the PBX.

## SIP watcher

Set `sip` entries to a dedicated branch or subaccount. Configure the PBX to hold or route the actual INVITE to the handset after registration, or send a separate branch to the handset. The watcher emits provisional replies and wakes the handset. SIP forwarding, answer, and media are provided by the PBX or proxy. A watcher branch ends with 480 at the hold deadline or 487 after a matching CANCEL.

Two rejected authenticated attempts open the per-account circuit breaker by default. Change `MAX_AUTH_FAILURES` or `WAKE_HOLD_SECONDS` as needed. After correcting credentials, restart with the new config. Use `docker compose kill -s SIGHUP voippbx-bridge` to clear the circuit without reloading config.

## Home Assistant

Run `../stage_ha_addons.sh /path/to/ha-add-ons` from this directory. The destination contains two complete build contexts and `repository.yaml`. Copy the staged `voippbx_bridge` folder into Home Assistant's local `/addons` directory and reload the add-on store, or publish the staged repository to your own Git host and add its URL in the store.

## PBX guides

- [Asterisk and FreePBX](guides/asterisk-freepbx.md)
- [OpenSIPS](guides/opensips-rfc8599.md)
- [Kamailio](guides/kamailio-tsilo.md)
- [FusionPBX and FreeSWITCH](guides/fusionpbx-freeswitch.md)
- [FRITZ!Box and VoIP.ms](guides/fritzbox-and-voipms.md)

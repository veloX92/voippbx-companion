# VoipPBX Push Relay

Stateless Go relay for APNs and FCM. Each enrollment returns an opaque AES-256-GCM route token and a wake secret. The relay verifies the bearer secret in constant time or verifies the HMAC over the timestamp and exact request body. HMAC replay protection and rate limits use bounded in-memory state, so use one relay instance per public endpoint when relying on process-local replay protection. Rotation accepts the previous token key while clients re-enroll.

## Run locally

Copy `.env.example` to `.env`. Set `RELAY_TOKEN_KEY` to a new random 32-byte value, such as the output of `openssl rand -hex 32`. Leave `DRY_RUN_MODE=true` to test without credentials. Run `docker compose up -d push-relay`, then check `GET http://127.0.0.1:8080/healthz`. Set `ENROLL_APP_KEY` before exposing enrollment on a shared endpoint. Live service allows enrolling `com.voippbx.voippbx` by default. Set `ENROLL_BUNDLE_IDS` to the comma-separated bundle IDs used by your deployment.

For live service set `DRY_RUN_MODE=false`, configure an APNs token-signing key and/or FCM service account, and serve the relay over HTTPS. Supply credentials with the supported base64 variables or mount the files read-only and use the path variables. For Cloudflare use `docker compose --profile tunnel up -d` with `TUNNEL_TOKEN` and origin `http://push-relay:8080`. Set `TRUST_CLOUDFLARE_IP=true` only behind a tunnel that controls that header. The relay accepts it from loopback or from a peer in `TRUST_CLOUDFLARE_PROXY_CIDRS`. On Docker, use the specific tunnel container address or a dedicated private subnet. The sample Compose binding is local to the host.

For a direct TLS endpoint, set `RELAY_DOMAIN` to a DNS name pointing at the host and run `docker compose --profile tls up -d`. The optional Caddy service obtains and renews the certificate, overwrites `X-Real-IP` with `{remote_host}`, and proxies to the private `push-relay` container. Set `TRUST_FORWARDED_IP=true` and `TRUST_PROXY_CIDRS` to your Docker/Caddy proxy subnet (for example `172.16.0.0/12` or the specific Caddy container IP) so per-client IP rate limiting isolates external callers instead of sharing Caddy's bridge IP. Keep ports 80 and 443 reachable for ACME and client traffic.

## Production checklist

- Set `DRY_RUN_MODE=false` and use a new `RELAY_TOKEN_KEY`. Keep `RELAY_PREVIOUS_TOKEN_KEY` only during a planned key rotation.
- The relay strips caller names and numbers before forwarding alerts by default. Only set `STRIP_CALLER_METADATA=false` for installations where people have opted into caller details. Disable metadata at the PBX too to keep it out of relay requests.
- Configure the APNs `.p8` key, key ID and team ID (plus optional `APNS_SANDBOX_KEY_*` if using separate sandbox/production keys), and/or an FCM service-account JSON file. Mount credential files read-only or use the base64 variables. Never commit either credential format.
- Set `ENROLL_APP_KEY` and the exact `ENROLL_BUNDLE_IDS` values used by the app builds. Keep enrollment behind your TLS reverse proxy (`TRUST_FORWARDED_IP=true` + `TRUST_PROXY_CIDRS`), and configure proxy access logs to exclude request bodies and `Authorization` / `X-VoipPBX-*` headers.
- Note that synthetic PushKit `/v1/test-wake` requests are rejected when `DRY_RUN_MODE=false` (Apple restricts VoIP pushes to genuine incoming calls); Android FCM test wakes remain supported.
- Run one relay instance per public endpoint when using the built-in replay protection. The replay and rate-limit state is process-local and is not shared between replicas.
- Build the Flutter app with `--dart-define=PUSH_RELAY_URL=https://relay.example.com` (the built-in hosted default) and, when enrollment is protected, `--dart-define=PUSH_RELAY_APP_KEY=...`. Account-level relay URLs and manually entered enrollment keys still take precedence.

## Endpoints

- `GET /healthz` checks the HTTP process.
- `POST /v1/enroll` accepts `platform`, `deviceToken`, `bundleId` and `sandbox`. Send the optional enrollment key as `X-VoipPBX-App-Key`.
- `POST /v1/wake` accepts `routeToken`, `event`, `callId`, `accountId` and optional `callerNumber`, `callerName` and handset-side `sipCallId`. Authenticate with `Authorization: Bearer WAKE_SECRET` or send `X-VoipPBX-Timestamp` (Unix seconds) and `X-VoipPBX-Signature` (hex HMAC-SHA256 using the wake secret on `timestamp.raw-body`). Signed requests have a five-minute clock tolerance.
- `POST /v1/test-wake` accepts the same request shape with `event: "test_wake"` and requests a temporary call presentation without SIP registration. This signed event is accepted only at the test endpoint. A dry-run acceptance exercises relay credentials and routing without contacting the provider.

Each iOS incoming-call route uses a PushKit token and a `.voip` topic. Standard APNs requires its own token and route for cancellation, MWI and alerts. Android uses a data-only FCM message with a 25-second TTL. The relay keeps no database, SIP credentials or call logs.

## Home Assistant

Generate the add-on build contexts using `../stage_ha_addons.sh /path/to/ha-add-ons`. Copy the staged relay folder to Home Assistant's local `/addons` directory or add your own staged Git repository to the store. Start in dry-run mode and put a TLS endpoint in front of the relay before enrolling devices over the Internet.



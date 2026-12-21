# VoipPBX Hosted SIP Push Proxy (Option 3)

Optional multi-tenant SIP registration watcher for users who cannot edit their PBX dialplan or host `push_bridge` on their own network.

## Security model

- **Opt-in only:** Users explicitly enable it in **Settings → Push Setup → Cloud Push Proxy** and can delete their registration immediately at any time (`DELETE /v1/registrations/{id}`).
- **Encrypted at rest:** SIP credentials are encrypted with **AES-256-GCM** (`PROXY_STORE_KEY`, with rotation via `PROXY_PREVIOUS_STORE_KEY`). Management tokens are stored as SHA-256 hashes only.
- **SSRF protection:** Every SIP target address is DNS-resolved and validated to be a public global unicast IP before dialing. Loopback, RFC 1918 private networks, CGNAT (`100.64.0.0/10`), link-local, and ULA IPv6 ranges are blocked.
- **Fail2Ban protection:** After `MAX_AUTH_FAILURES` (default 2) failed SIP auth attempts, the per-account circuit breaker pauses registration and reports `auth_failed` to the app.
- **Zero audio / zero caller metadata:** The proxy never carries RTP audio and strips caller names/numbers before waking your configured `RELAY_URL`.
- **Public edge hardening:** Identical Cloudflare-only ingress checks (`PUBLIC_EDGE_MODE=true`), IPv6 `/64` rate limiting, and per-IP/global registration caps.

## How SIP handoff works

The proxy registers a parallel SIP contact on the user's extension. When an incoming `INVITE` arrives, it sends `100 Trying` + `180 Ringing`, holds the branch for `WAKE_HOLD_SECONDS` (default 15s), and posts a signed HMAC wake to `RELAY_URL`. PBXs that allow multiple contacts per extension (e.g. Asterisk PJSIP `max_contacts >= 2`, Kamailio, FusionPBX, most cloud SIP providers) ring the handset as soon as it wakes and registers.

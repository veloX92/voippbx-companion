# VoipPBX Open-Source Companion Suite

Everything you need to wake iOS and Android devices for incoming SIP calls — fully open source (MIT) so you can inspect every line of code before running it on your PBX or home server.

## Why does iOS need a wake alert?

Apple suspends background SIP sockets shortly after an iPhone is locked and requires every PushKit VoIP push to report a genuine incoming call. Because plain SIP PBXs only speak SIP, **VoipPBX gives you 4 transparent ways to receive calls**:

| Option | Component | iOS (locked) | SIP creds leave your network? | How to run |
|---|---|:---:|:---:|---|
| **1. PBX Webhook** | [`push_bridge/guides/voippbx-wake`](push_bridge/guides/voippbx-wake) | ✅ | **No** | 3-line dialplan hook on Asterisk/FreePBX, FreeSWITCH, Kamailio, or OpenSIPS |
| **2. Self-Hosted Bridge** | [`push_bridge/`](push_bridge/README.md) | ✅ | **No** | Docker Compose or Home Assistant Add-on |
| **3. SIP Push Proxy** | [`sip_push_proxy/`](sip_push_proxy/README.md) | ✅ | Optional (hosted or self-hosted) | Opt-in in app or self-host via Docker Compose |
| **4. Direct Background Socket** | Built into Android app | Android only | **No** | No backend needed |

---

## Quick Start with Docker Compose (Self-Hosted)

Use [`docker-compose.selfhost.yml`](docker-compose.selfhost.yml) with Docker Compose profiles to run only the components you need:

### A. Self-host `push_bridge` only (uses your configured relay URL)
```bash
cp push_bridge/.env.example push_bridge/.env
# Paste RELAY_URL, ACCOUNT_ID, ROUTE_TOKEN, WAKE_SECRET from VoipPBX -> Settings -> Push Setup
docker compose -f docker-compose.selfhost.yml --profile bridge up -d --build
```

### B. Self-host your own `push_relay` (your own Apple APNs `.p8` & Firebase credentials)
```bash
cp push_relay/.env.example push_relay/.env
# Configure RELAY_TOKEN_KEY, ENROLL_APP_KEY, APNs/FCM credentials, and DRY_RUN_MODE=false
docker compose -f docker-compose.selfhost.yml --profile relay up -d --build
```

### C. Self-host `sip_push_proxy` (RAM-only by default, scrubs passwords to SIP `HA1`)
```bash
cp sip_push_proxy/.env.example sip_push_proxy/.env
# Configure PROXY_APP_KEY, PROXY_STORE_KEY, and RELAY_URL
docker compose -f docker-compose.selfhost.yml --profile proxy up -d --build
```

### D. Run the full self-hosted stack
```bash
docker compose -f docker-compose.selfhost.yml --profile bridge --profile relay --profile proxy up -d --build
```

---

## Home Assistant Add-on

Run `./stage_ha_addons.sh /path/to/ha-add-ons` to generate a ready-to-install Home Assistant add-on repository for `push_bridge`.

## Security & Privacy Highlights

- **Zero external Go dependencies:** All three Go services (`push_relay`, `push_bridge`, `sip_push_proxy`) build with the Go standard library only, compiled into static `distroless/static:nonroot` images.
- **Hardened containers:** `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, loopback-only ports by default, and strict resource limits.
- **Caller metadata stripped by default:** Neither the bridge, proxy, nor relay forwards caller names/numbers unless you explicitly opt in.
- **SSRF & credential hardening (`sip_push_proxy`):** Blocks all private/loopback/CGNAT/link-local SIP targets, scrubs plaintext SIP passwords to realm-scoped `HA1` after the first `200 OK`, runs RAM-only by default, and auto-expires inactive registrations after 7 days.

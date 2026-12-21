# VoipPBX Companion — Incoming Call Alerts

This repository contains the open-source helper tools that let **VoipPBX** wake up your iPhone or Android phone when an incoming SIP call arrives while the screen is locked.

Everything here is **MIT-licensed** and written with **zero external dependencies** so you can read, audit, and self-host every line yourself.

---

## Why is this needed at all?

When you lock an **iPhone**, Apple pauses background network connections to save battery. That means your phone stops listening to your SIP server directly. To make a locked iPhone ring, **something** has to send a wake-up push alert through Apple Push Notification service (APNs).

Most iOS VoIP apps solve this by asking for your SIP username and password and storing them on their own cloud servers. **VoipPBX gives you a choice** — you can keep your SIP password 100% private on your own network, or opt in to a proxy if you don't have access to your phone system.

---

## Which option should I pick?

Pick the first one that matches your setup:

1. **You only use Android** → **You don't need anything from this repo.**
   Android can keep a direct connection open in the background inside the VoipPBX app. *(If your phone's battery saver kills background calls, pick Option 1, 2, or 3 below.)*

2. **You manage your own PBX** *(Asterisk, FreePBX, FreeSWITCH/FusionPBX, Kamailio, OpenSIPS)* → **Pick Option 1: PBX Wake Script**
   - **What it does:** Your PBX runs a small script right before ringing your extension, sending a signed wake request to the VoipPBX push relay so Apple/Google can wake your phone.
   - **No Docker or extra server required.**
   - **Your SIP password and call audio never leave your PBX.**

3. **You use a hosted SIP provider (can't edit the PBX), but you have Docker or Home Assistant at home/office** → **Pick Option 2: Self-Hosted Bridge (`push_bridge`)**
   - **What it does:** A lightweight container runs on your own network, watches for incoming calls on your line, and sends a signed wake request to the VoipPBX push relay.
   - **No PBX changes required.**
   - **Your SIP password stays strictly on your own machine/LAN.**

4. **You can't edit your PBX and don't want to run Docker** → **Pick Option 3: SIP Push Proxy (`sip_push_proxy`)**
   - **What it does:** Acts like the cloud push service used by Acrobits, Bria, and Linphone — it keeps a SIP registration alive while your iPhone is asleep and wakes your phone when a call comes in.
   - **Zero PBX setup.** You can either opt in inside the VoipPBX app or **self-host this exact proxy yourself** using Docker below.
   - **How credentials are protected:** After the first successful registration, your plaintext SIP password is scrubbed from memory and replaced with a realm-scoped SIP digest hash (`HA1`). It runs in RAM-only mode by default, never carries call audio, auto-expires after 7 days of inactivity, and can be deleted in one tap from the app.

5. **You are compiling your own custom build of the app** → **Self-Host the Push Relay (`push_relay`)**
   - **What it does:** Receives wake requests from Option 1, 2, or 3 and delivers them directly to Apple APNs and Google Firebase FCM using your own Apple Developer and Firebase keys.
   - **Note:** Because Apple and Google tie push keys to the app publisher's bundle ID, users of the official App Store / Google Play app use the hosted VoipPBX push relay (configured automatically in **Settings → Push Setup**). The relay only forwards wake signals (encrypted route token + call/account ID) — never SIP passwords, call audio, or caller ID by default.

---

## Quick Comparison

| Option | Works on locked iPhone? | Needs PBX changes? | Needs Docker / server? | SIP password leaves your network? |
|---|:---:|:---:|:---:|:---:|
| **1. PBX Wake Script (`voippbx-wake`)** | ✅ Yes | Small 3-line hook | ❌ No | **No** |
| **2. Self-Hosted Bridge (`push_bridge`)** | ✅ Yes | ❌ No | Yes (Docker / HA) | **No** |
| **3. SIP Push Proxy (`sip_push_proxy`)** | ✅ Yes | ❌ No | Optional (opt-in or self-host) | Only if using a hosted proxy |
| **4. Android Background Mode** | ❌ Android only | ❌ No | ❌ No | **No** |

---

## How to install each option

### Option 1 — PBX Wake Script (No Docker)

1. Open **VoipPBX → Settings → Push Setup**, choose your line, and tap **Enroll Device**.
2. Follow the guide for your PBX:
   - [Asterisk / FreePBX](push_bridge/guides/asterisk-freepbx.md) (uses [`voippbx-wake`](push_bridge/guides/voippbx-wake))
   - [FusionPBX / FreeSWITCH](push_bridge/guides/fusionpbx-freeswitch.md) (uses [`voippbx-wake.lua`](push_bridge/guides/voippbx-wake.lua))
   - [Kamailio](push_bridge/guides/kamailio-tsilo.md)
   - [OpenSIPS (RFC 8599)](push_bridge/guides/opensips-rfc8599.md)
   - [FRITZ!Box & VoIP.ms](push_bridge/guides/fritzbox-and-voipms.md)

### Option 2 — Self-Hosted Bridge (`push_bridge` via Docker)

```bash
git clone https://github.com/veloX92/voippbx-companion.git
cd voippbx-companion
cp push_bridge/.env.example push_bridge/.env
# Paste RELAY_URL, ACCOUNT_ID, ROUTE_TOKEN, WAKE_SECRET from VoipPBX -> Settings -> Push Setup
docker compose -f docker-compose.selfhost.yml --profile bridge up -d --build
```

**Using Home Assistant?** Run `./stage_ha_addons.sh /path/to/ha-add-ons` to generate a ready-to-install Home Assistant add-on repository.

### Option 3 — Self-Hosted SIP Push Proxy (`sip_push_proxy` via Docker)

```bash
cp sip_push_proxy/.env.example sip_push_proxy/.env
# Set PROXY_APP_KEY, PROXY_STORE_KEY (64 hex chars each), and RELAY_URL
docker compose -f docker-compose.selfhost.yml --profile proxy up -d --build
```

### Advanced — Self-Hosted Push Relay (`push_relay` via Docker)

Only needed if you want to use your own Apple Developer APNs `.p8` key and Firebase project:

```bash
cp push_relay/.env.example push_relay/.env
# Set RELAY_TOKEN_KEY, ENROLL_APP_KEY, APNs/FCM credentials, and DRY_RUN_MODE=false
docker compose -f docker-compose.selfhost.yml --profile relay up -d --build
```

### Run everything together

```bash
docker compose -f docker-compose.selfhost.yml --profile bridge --profile relay --profile proxy up -d --build
```

---

## Security & Privacy at a Glance

- **Zero third-party Go packages:** `push_bridge`, `push_relay`, and `sip_push_proxy` use only the Go standard library and compile into minimal non-root `distroless` containers.
- **No call audio:** None of these tools ever touch or relay voice/RTP audio.
- **No caller ID by default:** Caller names and phone numbers are stripped unless you explicitly turn them on.
- **Hardened containers:** Read-only root filesystems, all Linux capabilities dropped (`cap_drop: [ALL]`), `no-new-privileges`, loopback-only ports by default, and SSRF protection against private LAN targets.

## License

MIT — see [LICENSE](LICENSE).

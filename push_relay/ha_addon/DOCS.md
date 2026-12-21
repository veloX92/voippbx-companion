# Push Relay add-on

Generate a 32-byte relay key and set `relay_token_key` in **Configuration**. Start in dry-run mode. Map port 8080 in the Network section if you need LAN access, then check `http://HOME_ASSISTANT_LAN_IP:8080/healthz`. Define an HTTPS endpoint to reach the relay from a handset.

For live APNs, enter the base64-encoded .p8 file and its key and team IDs. For FCM, enter the base64-encoded Firebase service account JSON. Disable dry-run once the platform credentials are in place. When rotating the relay key, set `relay_previous_token_key` to the old value until devices re-enroll.

Use the configured bundle allowlist and enrollment key on shared relays. To honor Cloudflare client addresses, enable the option and supply the trusted tunnel proxy CIDRs. Leave the host port unmapped when the relay is available to the tunnel over the add-on network.

# FRITZ!Box and VoIP.ms

Use a dedicated FRITZ!Box IP telephone account or VoIP.ms subaccount for the bridge watcher. Use separate credentials for the handset or route through a local PBX that can hold and then forward the call to the handset. Configure the VoIP.ms DID or local PBX ring group to reach the watcher and the real handset path.

Copy the `sip` example from [config.example.yaml](../config.example.yaml) and set the watcher user, password, registrar and transport. For a FRITZ!Box on the LAN, use the router's SIP hostname; for VoIP.ms use the same point of presence configured for that subaccount. Use server-validated TLS if supported by that endpoint. The watcher stops retrying after two rejected authentications by default. Correct the account before restarting it.

Place a test inbound call, then cancel before answer. Verify both the handset wake and the PBX's real SIP delivery path.

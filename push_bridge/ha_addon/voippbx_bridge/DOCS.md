# VoipPBX Bridge add-on

Paste the Home Assistant snippet from VoipPBX Push Setup into **Configuration**. Set `bridge_secret` to the same secret as your PBX hook. The add-on listens on internal port 8081. Map that port in the Network section if a LAN PBX needs access. Send PBX events to `http://HOME_ASSISTANT_LAN_IP:8081/hook/incoming`.

For multiple routes or a SIP watcher, create `voippbx-bridge.json` in the Home Assistant configuration directory using the companion repository’s example. Use a reserved line or ring group for the watcher and keep the configuration file private. The add-on's account fields can be left blank when all routes come from that file.

Use an independent standard APNs route for iOS non-call events. Restart after a credential change or to reset the SIP authentication circuit.

# OpenSIPS RFC 8599

Use [the single-line mid-registrar blueprint](../../community_proxy/opensips.cfg) for a dedicated upstream line. In an existing registrar deployment enable PN support on the module that owns the location table. The following example assumes that module is `registrar`. Load `event_routing.so`, `json.so` and `rest_client.so` alongside the existing transaction and location modules.

```opensips
modparam("registrar", "pn_enable", true)
modparam("registrar", "pn_providers", "apns,fcm")
modparam("registrar", "pn_refresh_timeout", 15)
```

For a single enrolled contact per line, create the INVITE transaction before invoking `lookup("location")`. When the result is 2, the registrar is waiting for a refreshed contact to fork the INVITE. Invoke the following route once from that branch while the original Call-ID is in scope. Configure `X-Bridge-Secret` and the line ID in the snippet. Install the same route with event `cancel_call` in the matching CANCEL transaction path.

```opensips
route[VOIPPBX_BRIDGE_WAKE] {
    $json(wake) := "{}";
    $json(wake/event) = $var(wake_event);
    $json(wake/accountId) = "REPLACE_ACCOUNT_ID";
    $json(wake/callId) = $ci;
    $json(wake/callerNumber) = $fU;
    rest_append_hf("X-Bridge-Secret: REPLACE_SECRET");
    rest_post("http://192.0.2.20:8081/hook/incoming", $json_compact(wake),
              "application/json", $var(body), $var(content_type), $var(http_status));
}
```

Set `$var(wake_event) = "incoming_call";` before calling `route(VOIPPBX_BRIDGE_WAKE);`. Multi-contact deployments need to associate the original transaction and target enrollment with the contact refresh event. Keep timer-driven contact refreshes separate from call wakes so they never generate a PushKit call. See [OpenSIPS 3.4 registrar documentation](https://docs.opensips.org/manual/3-4/modules/registrar/).

# Kamailio tsilo

Load `tm`, `usrloc`, `registrar`, `tsilo`, `jansson` and `http_async_client` in your existing authenticated Kamailio registrar. In the INVITE route for the dedicated VoipPBX address of record, set the local ringing window long enough for the handset to register. If location lookup has no reachable contact, create and store the transaction with the same address of record used by REGISTER.

```kamailio
if (t_newtran() && ts_store()) {
    t_reply("180", "Ringing");
    $var(wake_event) = "incoming_call";
    route(VOIPPBX_WAKE);
}
exit;
```

In the successful REGISTER path, after `save("location")`, use `ts_append("location", "$tu");` to append the newly registered contact to a pending INVITE. Before relaying a matching CANCEL, call the same HTTP route with `$var(wake_event) = "cancel_call";`.

```kamailio
route[VOIPPBX_WAKE] {
    $var(wake_json) = "{}";
    jansson_set("string", "event", "$var(wake_event)", "$var(wake_json)");
    jansson_set("string", "accountId", "REPLACE_ACCOUNT_ID", "$var(wake_json)");
    jansson_set("string", "callId", "$ci", "$var(wake_json)");
    jansson_set("string", "callerNumber", "$fU", "$var(wake_json)");
    $http_req(method) = "POST";
    $http_req(hdr) = "Content-Type: application/json";
    $http_req(hdr) = "X-Bridge-Secret: REPLACE_SECRET";
    $http_req(body) = $var(wake_json);
    $http_req(suspend) = 0;
    http_async_query("http://192.0.2.20:8081/hook/incoming", "VOIPPBX_WAKE_REPLY");
}
route[VOIPPBX_WAKE_REPLY] {
    if (!$http_ok || $http_rs != 204) xlog("L_WARN", "VoipPBX wake failed\n");
}
```

Run `kamailio -c` before reload. Test a new INVITE, a wake-triggered REGISTER and caller cancellation on the lab line.

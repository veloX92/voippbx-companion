package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/voippbx/push-relay/internal/ratelimit"
	"github.com/voippbx/push-relay/internal/token"
)

func TestWakeAuthentication(t *testing.T) {
	sealer, err := token.New(strings.Repeat("07", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	h := New(Options{Sealer: sealer, DryRun: true, EnrollKey: "app-key", EnrollBundleIDs: map[string]bool{"com.example.app": true}})
	now := time.Now()
	request := func(path string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		for key, value := range headers {
			r.Header.Set(key, value)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	device := []byte(`{"platform":"fcm","deviceToken":"test-device","bundleId":"com.example.app"}`)
	if w := request("/v1/enroll", device, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("unkeyed enrollment: %d", w.Code)
	}
	keyHeader := map[string]string{"X-VoipPBX-App-Key": "app-key"}
	unlisted := bytes.ReplaceAll(device, []byte("com.example.app"), []byte("com.example.other"))
	if w := request("/v1/enroll", unlisted, keyHeader); w.Code != http.StatusForbidden {
		t.Fatalf("unlisted enrollment: %d", w.Code)
	}
	w := request("/v1/enroll", device, keyHeader)
	var enroll token.Enrollment
	if err := json.Unmarshal(w.Body.Bytes(), &enroll); w.Code != http.StatusCreated || err != nil {
		t.Fatalf("enrollment: %d, %v", w.Code, err)
	}
	body, err := json.Marshal(wake{RouteToken: enroll.RouteToken, Event: "incoming_call", CallID: "one", AccountID: "line"})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(at time.Time, payload []byte) map[string]string {
		stamp := strconv.FormatInt(at.Unix(), 10)
		mac := hmac.New(sha256.New, []byte(enroll.WakeSecret))
		mac.Write([]byte(stamp + "."))
		mac.Write(payload)
		return map[string]string{
			"X-VoipPBX-Timestamp": stamp,
			"X-VoipPBX-Signature": hex.EncodeToString(mac.Sum(nil)),
		}
	}
	signed := sign(now, body)
	for _, tc := range []struct {
		name    string
		path    string
		headers map[string]string
		want    int
	}{
		{"route alone", "/v1/wake", nil, 401},
		{"bad bearer", "/v1/wake", map[string]string{"Authorization": "Bearer wrong"}, 401},
		{"valid bearer", "/v1/wake", map[string]string{"Authorization": "Bearer " + enroll.WakeSecret}, 200},
		{"expired", "/v1/wake", sign(now.Add(-6*time.Minute), body), 401},
		{"future", "/v1/wake", sign(now.Add(6*time.Minute), body), 401},
		{"altered body", "/v1/wake", sign(now, append(bytes.Clone(body), ' ')), 401},
		{"missing signature", "/v1/wake", map[string]string{"X-VoipPBX-Timestamp": signed["X-VoipPBX-Timestamp"]}, 401},
		{"wrong endpoint", "/v1/test-wake", signed, 400},
		{"valid HMAC", "/v1/wake", signed, 200},
		{"replay", "/v1/wake", signed, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := request(tc.path, body, tc.headers)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d", w.Code, tc.want)
			}
			if tc.want == 200 && !strings.Contains(w.Body.String(), `"dryRun":true`) {
				t.Fatal("expected dry run confirmation")
			}
		})
	}
	testBody := bytes.ReplaceAll(body, []byte("incoming_call"), []byte("test_wake"))
	testHeaders := sign(now, testBody)
	if w := request("/v1/wake", testBody, testHeaders); w.Code != http.StatusBadRequest {
		t.Fatalf("test wake accepted as a production event: %d", w.Code)
	}
	if w := request("/v1/test-wake", testBody, testHeaders); w.Code != http.StatusOK {
		t.Fatalf("signed test wake rejected: %d", w.Code)
	}
	if w := request("/v1/wake", make([]byte, 8193), nil); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize body: %d", w.Code)
	}
}

func TestCloudflareClientIPTrustToggle(t *testing.T) {
	makeServer := func(trust bool) http.Handler {
		s := &server{
			Options: Options{
				TrustCloudflareIP: trust,
				TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")},
			},
			ips:    ratelimit.New(8, 1, 0, time.Hour),
			routes: ratelimit.New(8, 1, 0, time.Hour),
			replay: make(map[[sha256.Size]byte]time.Time),
		}
		return s.limited(nil, func(w http.ResponseWriter, _ *http.Request, _ time.Time) {
			w.WriteHeader(http.StatusNoContent)
		})
	}
	request := func(handler http.Handler, remote, cloudflare string) int {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.RemoteAddr = remote
		req.Header.Set("CF-Connecting-IP", cloudflare)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder.Code
	}
	withoutTrust := makeServer(false)
	if request(withoutTrust, "198.51.100.10:1234", "203.0.113.1") != http.StatusNoContent || request(withoutTrust, "198.51.100.10:1234", "203.0.113.2") != http.StatusTooManyRequests {
		t.Fatal("CF-Connecting-IP changed the identity while trust was disabled")
	}
	withTrust := makeServer(true)
	first, second := request(withTrust, "198.51.100.10:1234", "203.0.113.1"), request(withTrust, "198.51.100.10:1234", "203.0.113.2")
	if first != http.StatusNoContent || second != http.StatusNoContent {
		t.Fatalf("trusted CF-Connecting-IP did not isolate client identities: %d, %d", first, second)
	}
	if request(withTrust, "198.51.100.11:1234", "203.0.113.3") != http.StatusNoContent ||
		request(withTrust, "198.51.100.11:1234", "203.0.113.4") != http.StatusTooManyRequests {
		t.Fatal("an untrusted peer changed its identity via CF-Connecting-IP")
	}
}

func TestForwardedClientIPTrustToggle(t *testing.T) {
	makeServer := func(trust bool) http.Handler {
		s := &server{
			Options: Options{
				TrustForwardedIP:  trust,
				TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("172.18.0.0/16")},
			},
			ips:    ratelimit.New(8, 1, 0, time.Hour),
			routes: ratelimit.New(8, 1, 0, time.Hour),
			replay: make(map[[sha256.Size]byte]time.Time),
		}
		return s.limited(nil, func(w http.ResponseWriter, _ *http.Request, _ time.Time) {
			w.WriteHeader(http.StatusNoContent)
		})
	}
	request := func(handler http.Handler, remote, realIP, xff string) int {
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		req.RemoteAddr = remote
		if realIP != "" {
			req.Header.Set("X-Real-IP", realIP)
		}
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder.Code
	}
	withoutTrust := makeServer(false)
	if request(withoutTrust, "172.18.0.2:1234", "203.0.113.10", "") != http.StatusNoContent ||
		request(withoutTrust, "172.18.0.2:1234", "203.0.113.11", "") != http.StatusTooManyRequests {
		t.Fatal("X-Real-IP changed the identity while forwarded trust was disabled")
	}
	withTrust := makeServer(true)
	if request(withTrust, "172.18.0.2:1234", "203.0.113.10", "") != http.StatusNoContent ||
		request(withTrust, "172.18.0.2:1234", "203.0.113.11", "") != http.StatusNoContent {
		t.Fatal("trusted X-Real-IP did not isolate client identities")
	}
	if request(withTrust, "172.18.0.2:1234", "", "198.51.100.1, 203.0.113.12") != http.StatusNoContent ||
		request(withTrust, "172.18.0.2:1234", "", "198.51.100.1, 203.0.113.13") != http.StatusNoContent {
		t.Fatal("trusted X-Forwarded-For did not isolate client identities")
	}
	if request(withTrust, "198.51.100.11:1234", "203.0.113.14", "") != http.StatusNoContent ||
		request(withTrust, "198.51.100.11:1234", "203.0.113.15", "") != http.StatusTooManyRequests {
		t.Fatal("an untrusted peer changed its identity via X-Real-IP")
	}
}

type captureSender struct {
	last map[string]string
}

func (c *captureSender) Send(_ context.Context, _ token.Device, data map[string]string) error {
	c.last = data
	return nil
}

func TestProductionPushKitTestWakeBlockedAndCallerMetaStripped(t *testing.T) {
	sealer, err := token.New(strings.Repeat("07", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	apnsSender := &captureSender{}
	fcmSender := &captureSender{}
	h := New(Options{
		Sealer:          sealer,
		APNs:            apnsSender,
		FCM:             fcmSender,
		DryRun:          false,
		StripCallerMeta: true,
		EnrollBundleIDs: map[string]bool{"com.voippbx.voippbx": true},
	})
	enroll := func(body string) token.Enrollment {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/v1/enroll", strings.NewReader(body))
		r.RemoteAddr = "203.0.113.50:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusCreated {
			t.Fatalf("enroll failed: %d %s", w.Code, w.Body.String())
		}
		var out token.Enrollment
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ios := enroll(`{"platform":"apns_voip","deviceToken":"` + strings.Repeat("ab", 32) + `","bundleId":"com.voippbx.voippbx"}`)
	android := enroll(`{"platform":"fcm","deviceToken":"fcm-token-12345","bundleId":"com.voippbx.voippbx"}`)

	post := func(path string, payload wake, secret string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.RemoteAddr = "203.0.113.50:1234"
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Production synthetic PushKit test_wake must be rejected.
	if w := post("/v1/test-wake", wake{RouteToken: ios.RouteToken, Event: "test_wake", CallID: "c1", AccountID: "a1"}, ios.WakeSecret); w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for live PushKit test_wake, got %d", w.Code)
	}
	// Production FCM test_wake remains allowed.
	if w := post("/v1/test-wake", wake{RouteToken: android.RouteToken, Event: "test_wake", CallID: "c2", AccountID: "a1"}, android.WakeSecret); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for live FCM test_wake, got %d", w.Code)
	}
	// Real incoming_call on iOS strips caller metadata when StripCallerMeta is true.
	if w := post("/v1/wake", wake{RouteToken: ios.RouteToken, Event: "incoming_call", CallID: "c3", AccountID: "a1", CallerNumber: "+3012345", CallerName: "Alice"}, ios.WakeSecret); w.Code != http.StatusOK {
		t.Fatalf("expected 200 for live iOS incoming_call, got %d", w.Code)
	}
	if _, hasNum := apnsSender.last["callerNumber"]; hasNum {
		t.Fatal("expected callerNumber to be stripped")
	}
	if _, hasName := apnsSender.last["callerName"]; hasName {
		t.Fatal("expected callerName to be stripped")
	}
}

func TestEnrollRateLimitTighterThanWake(t *testing.T) {
	sealer, err := token.New(strings.Repeat("07", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	h := New(Options{Sealer: sealer, DryRun: true})
	var limited int
	for i := 0; i < 10; i++ {
		r := httptest.NewRequest(http.MethodPost, "/v1/enroll", strings.NewReader(`{"platform":"fcm","deviceToken":"tok","bundleId":"com.voippbx.voippbx"}`))
		r.RemoteAddr = "203.0.113.99:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			limited++
		}
	}
	if limited == 0 {
		t.Fatal("expected stricter /v1/enroll rate limit to trigger within 10 burst requests")
	}
}

type testSender struct{ Sender }

func TestSenderForEnvironment(t *testing.T) {
	prod, sandbox, android := &testSender{}, &testSender{}, &testSender{}
	opts := Options{APNs: prod, APNsSandbox: sandbox, FCM: android}
	for _, tc := range []struct {
		platform string
		sandbox  bool
		want     Sender
	}{
		{"apns_voip", false, prod},
		{"apns_voip", true, sandbox},
		{"apns_alert", true, sandbox},
		{"fcm", true, android},
	} {
		if opts.senderFor(token.Device{Platform: tc.platform, Sandbox: tc.sandbox}) != tc.want {
			t.Errorf("wrong sender for %s sandbox=%v", tc.platform, tc.sandbox)
		}
	}
	opts.APNsSandbox = nil
	if opts.senderFor(token.Device{Platform: "apns_voip", Sandbox: true}) != prod {
		t.Error("expected shared APNs key")
	}
}

func TestPublicEdge(t *testing.T) {
	sealer, err := token.New(strings.Repeat("07", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{PublicEdge: true, Sealer: sealer, DryRun: true, EnrollKey: strings.Repeat("x", 32), EnrollBundleIDs: map[string]bool{"com.example.app": true}, TrustCloudflareIP: true, TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")}}
	h := New(opts)
	sendSigned := func(peer, ip string, body []byte, secret string) int {
		r := httptest.NewRequest("POST", "/v1/wake", bytes.NewReader(body))
		r.RemoteAddr = peer + ":8080"
		r.Header.Set("CF-Connecting-IP", ip)
		if secret != "" {
			stamp := strconv.FormatInt(time.Now().Unix(), 10)
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write([]byte(stamp + "."))
			mac.Write(body)
			r.Header.Set("X-VoipPBX-Timestamp", stamp)
			r.Header.Set("X-VoipPBX-Signature", hex.EncodeToString(mac.Sum(nil)))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	const proxy = "192.0.2.2"
	const client = "203.0.113.8"
	if sendSigned("192.0.2.3", client, nil, "") != 403 || sendSigned(proxy, "", nil, "") != 403 {
		t.Fatal("untrusted request reached API")
	}
	// Unsigned Bearer wakes must be rejected on PublicEdge so replay protection is mandatory.
	e0, err := sealer.Enroll(token.Device{Platform: "fcm", BundleID: "com.example.app", DeviceToken: "bearer-check"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b0, _ := json.Marshal(wake{Event: "incoming_call", CallID: "c0", AccountID: "a0", RouteToken: e0.RouteToken})
	req := httptest.NewRequest("POST", "/v1/wake", bytes.NewReader(b0))
	req.RemoteAddr = proxy + ":8080"
	req.Header.Set("CF-Connecting-IP", client)
	req.Header.Set("Authorization", "Bearer "+e0.WakeSecret)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unsigned bearer wake on PublicEdge, got %d", rec.Code)
	}
	// Exhausting /healthz global bucket must not starve /v1/wake.
	for i := 0; i < 25; i++ {
		hr := httptest.NewRequest("GET", "/healthz", nil)
		hr.RemoteAddr = proxy + ":8080"
		hr.Header.Set("CF-Connecting-IP", client)
		h.ServeHTTP(httptest.NewRecorder(), hr)
	}
	for i := 0; i < 13; i++ {
		e, err := sealer.Enroll(token.Device{Platform: "fcm", BundleID: "com.example.app", DeviceToken: "same-target"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(wake{Event: "incoming_call", CallID: "test-" + strconv.Itoa(i), AccountID: "test", RouteToken: e.RouteToken})
		want := 200
		if i == 12 {
			want = 429
		}
		if got := sendSigned(proxy, client, body, e.WakeSecret); got != want {
			t.Fatalf("request %d got %d", i, got)
		}
	}
	opts.EnrollKey = ""
	h = New(opts)
	if sendSigned(proxy, client, nil, "") != 503 {
		t.Fatal("edge must fail closed")
	}
}

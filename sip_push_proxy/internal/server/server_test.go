package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/voippbx/sip-push-proxy/internal/netguard"
	"github.com/voippbx/sip-push-proxy/internal/relay"
	"github.com/voippbx/sip-push-proxy/internal/store"
)

type noopSender struct{}

func (noopSender) Send(context.Context, relay.Route, relay.Wake) error { return nil }

func TestRegistrationLifecycleAndSSRFBlock(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	st, err := store.Open("", strings.Repeat("aa", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	appKey := strings.Repeat("k", 32)
	mgr, h := New(ctx, Options{
		PublicEdge:        true,
		AppKey:            appKey,
		Store:             st,
		Sender:            noopSender{},
		Guard:             netguard.Guard{},
		TrustCloudflareIP: true,
		TrustedProxyCIDRs: []netip.Prefix{netip.MustParsePrefix("192.0.2.2/32")},
	})
	defer mgr.StopAll()

	doReq := func(method, path string, body any, headers map[string]string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		r := httptest.NewRequest(method, path, &buf)
		r.RemoteAddr = "192.0.2.2:44321"
		r.Header.Set("CF-Connecting-IP", "203.0.113.10")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	// Untrusted proxy rejected.
	bad := httptest.NewRequest("GET", "/healthz", nil)
	bad.RemoteAddr = "192.0.2.9:1234"
	bad.Header.Set("CF-Connecting-IP", "203.0.113.10")
	bw := httptest.NewRecorder()
	h.ServeHTTP(bw, bad)
	if bw.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted proxy, got %d", bw.Code)
	}

	// SSRF attempt to LAN IP blocked.
	ssrf := doReq("POST", "/v1/registrations", map[string]any{
		"accountId":  "acc1",
		"address":    "192.168.1.10:5060",
		"domain":     "lan.local",
		"transport":  "udp",
		"username":   "100",
		"password":   "secret",
		"routeToken": "vpbx_rt_abc",
		"wakeSecret": "wake123",
	}, map[string]string{"X-VoipPBX-App-Key": appKey})
	if ssrf.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF private IP, got %d %s", ssrf.Code, ssrf.Body.String())
	}

	// Valid public SIP target creates registration.
	created := doReq("POST", "/v1/registrations", map[string]any{
		"accountId":  "acc1",
		"address":    "1.1.1.1:5061",
		"domain":     "pbx.example.com",
		"transport":  "tls",
		"username":   "100",
		"password":   "secret",
		"routeToken": "vpbx_rt_abc",
		"wakeSecret": "wake123",
	}, map[string]string{"X-VoipPBX-App-Key": appKey})
	if created.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d %s", created.Code, created.Body.String())
	}
	var out struct {
		ID           string `json:"registrationId"`
		ManageSecret string `json:"manageSecret"`
	}
	if err := json.Unmarshal(created.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.ID, "vpbx_px_") || len(out.ManageSecret) != 64 {
		t.Fatalf("unexpected create response: %+v", out)
	}

	// Status requires valid Bearer manageSecret.
	if w := doReq("GET", "/v1/registrations/"+out.ID, nil, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without manageSecret, got %d", w.Code)
	}
	if w := doReq("GET", "/v1/registrations/"+out.ID, nil, map[string]string{"Authorization": "Bearer " + out.ManageSecret}); w.Code != http.StatusOK {
		t.Fatalf("expected 200 status, got %d %s", w.Code, w.Body.String())
	}

	// Delete removes registration and subsequent GET returns 401.
	if w := doReq("DELETE", "/v1/registrations/"+out.ID, nil, map[string]string{"Authorization": "Bearer " + out.ManageSecret}); w.Code != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", w.Code)
	}
	if st.Count() != 0 {
		t.Fatalf("expected 0 registrations after delete, got %d", st.Count())
	}
}

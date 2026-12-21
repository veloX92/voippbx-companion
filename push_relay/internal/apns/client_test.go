package apns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/voippbx/push-relay/internal/token"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestES256AndEventRouting(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var requests []*http.Request
	client, err := New(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "key-id", "team-id", &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		var body struct{ APS map[string]any }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.APS == nil {
			t.Fatalf("invalid APS payload: %v", err)
		}
		requests = append(requests, r)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(""))}, nil
	})})
	if err != nil {
		t.Fatal(err)
	}
	voip := token.Device{Platform: "apns_voip", BundleID: "com.example.app", DeviceToken: "test", Sandbox: true}
	alert := voip
	alert.Platform, alert.Sandbox = "apns_alert", false
	for _, event := range []string{"incoming_call", "cancel_call", "mwi", "alert"} {
		correct, incorrect := alert, voip
		if event == "incoming_call" {
			correct, incorrect = voip, alert
		}
		data := map[string]string{"event": event}
		if err := client.Send(t.Context(), correct, data); err != nil {
			t.Fatal(err)
		}
		if err := client.Send(t.Context(), incorrect, data); err == nil {
			t.Fatalf("misrouted %s", event)
		}
	}
	for i, r := range requests {
		wantHost, wantType, wantTopic, wantPriority := "api.push.apple.com", "background", alert.BundleID, "5"
		if i == 0 {
			wantHost, wantType, wantTopic, wantPriority = "api.sandbox.push.apple.com", "voip", voip.BundleID+".voip", "10"
		} else if i == 3 {
			wantType, wantPriority = "alert", "10"
		}
		if r.URL.Host != wantHost || r.Header.Get("apns-push-type") != wantType || r.Header.Get("apns-topic") != wantTopic || r.Header.Get("apns-priority") != wantPriority {
			t.Fatalf("unexpected routing for request %d", i)
		}
		expiry, _ := strconv.ParseInt(r.Header.Get("apns-expiration"), 10, 64)
		if ttl := time.Until(time.Unix(expiry, 0)); ttl < 20*time.Second || ttl > 25*time.Second {
			t.Fatalf("unexpected expiry %v", ttl)
		}
	}
	if len(requests) != 4 || requests[0].Header.Get("Authorization") != requests[3].Header.Get("Authorization") {
		t.Fatal("misrouted requests or JWT cache missed")
	}
	jwt := strings.Split(strings.TrimPrefix(requests[0].Header.Get("Authorization"), "bearer "), ".")
	if len(jwt) != 3 {
		t.Fatal("invalid JWT")
	}
	decode := base64.RawURLEncoding.DecodeString
	header, _ := decode(jwt[0])
	claims, _ := decode(jwt[1])
	sig, _ := decode(jwt[2])
	digest := sha256.Sum256([]byte(jwt[0] + "." + jwt[1]))
	if len(sig) != 64 || !ecdsa.Verify(&key.PublicKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) ||
		!strings.Contains(string(header), `"alg":"ES256"`) || !strings.Contains(string(claims), `"iss":"team-id"`) {
		t.Fatal("invalid ES256 claims or signature")
	}
}

func TestBearerCacheExpiresAfterFortyFiveMinutes(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	client, err := New(
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"key-id",
		"team-id",
		http.DefaultClient,
	)
	if err != nil {
		t.Fatal(err)
	}
	first, err := client.bearer(time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	cached, err := client.bearer(time.Unix(100, 0).Add(44 * time.Minute))
	if err != nil || cached != first {
		t.Fatalf("expected cached bearer, got %q, %v", cached, err)
	}
	rotated, err := client.bearer(time.Unix(100, 0).Add(45 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if rotated == first {
		t.Fatal("expected bearer rotation at the cache boundary")
	}
}

func TestStandardEventsNeverUseVoIPTopic(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var topics []string
	client, err := New(
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		"key-id",
		"team-id",
		&http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			topics = append(topics, r.Header.Get("apns-topic"))
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(""))}, nil
		})},
	)
	if err != nil {
		t.Fatal(err)
	}
	device := token.Device{Platform: "apns_alert", BundleID: "com.example.app", DeviceToken: "deadbeef"}
	for _, event := range []string{"cancel_call", "mwi", "alert"} {
		if err := client.Send(t.Context(), device, map[string]string{"event": event}); err != nil {
			t.Fatalf("send %s: %v", event, err)
		}
	}
	for _, topic := range topics {
		if strings.HasSuffix(topic, ".voip") {
			t.Fatalf("standard APNs event used VoIP topic %q", topic)
		}
	}
}

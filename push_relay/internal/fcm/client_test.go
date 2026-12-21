package fcm

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/voippbx/push-relay/internal/token"
)

func TestOAuthAndHighPriorityDataMessage(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(map[string]string{
		"project_id": "project", "client_email": "sender@example.test",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	})
	var exchanges, deliveries atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth", func(w http.ResponseWriter, r *http.Request) {
		exchanges.Add(1)
		parts := strings.Split(r.FormValue("assertion"), ".")
		if len(parts) != 3 || r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
			t.Error("invalid OAuth token request")
			w.WriteHeader(400)
			return
		}
		decode := base64.RawURLEncoding.DecodeString
		claims, _ := decode(parts[1])
		sig, _ := decode(parts[2])
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], sig); err != nil ||
			!strings.Contains(string(claims), scope) || !strings.Contains(string(claims), "sender@example.test") {
			t.Error("invalid service account assertion")
		}
		io.WriteString(w, `{"access_token":"fake-oauth","expires_in":3600}`)
	})
	mux.HandleFunc("POST /v1/projects/project/messages:send", func(w http.ResponseWriter, r *http.Request) {
		deliveries.Add(1)
		defer io.WriteString(w, `{"name":"projects/test/messages/1"}`)
		var request struct {
			Message struct {
				Token        string            `json:"token"`
				Data         map[string]string `json:"data"`
				Android      map[string]string `json:"android"`
				Notification json.RawMessage   `json:"notification"`
			} `json:"message"`
		}
		err := json.NewDecoder(r.Body).Decode(&request)
		msg := request.Message
		if err != nil || r.Header.Get("Authorization") != "Bearer fake-oauth" || msg.Token != "device" ||
			msg.Data["event"] != "incoming_call" || msg.Android["priority"] != "HIGH" ||
			msg.Android["ttl"] != "25s" || msg.Notification != nil {
			t.Errorf("invalid FCM data message: decode=%v auth=%q token=%q data=%v android=%v notification=%s", err, r.Header.Get("Authorization"), msg.Token, msg.Data, msg.Android, msg.Notification)
		}
	})
	var connections atomic.Int32
	server := httptest.NewUnstartedServer(mux)
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	client, err := New(cfg, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	client.tokenURL, client.endpoint = server.URL+"/oauth", server.URL
	for range 2 {
		if err := client.Send(t.Context(), token.Device{DeviceToken: "device"}, map[string]string{"event": "incoming_call"}); err != nil {
			t.Fatal(err)
		}
	}
	if connections.Load() != 1 {
		t.Errorf("expected connection reuse, got %d connections", connections.Load())
	}
	if exchanges.Load() != 1 || deliveries.Load() != 2 {
		t.Fatalf("exchanges: %d, deliveries: %d", exchanges.Load(), deliveries.Load())
	}
}

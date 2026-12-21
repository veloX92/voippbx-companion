package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/voippbx/push-relay/internal/token"
)

func TestBridgeWebhookAuthenticatesWithRelay(t *testing.T) {
	bridgeDir := filepath.Join("..", "..", "..", "push_bridge")
	if _, err := os.Stat(filepath.Join(bridgeDir, "go.mod")); os.IsNotExist(err) {
		t.Skip("bridge source is outside the relay-only checkout")
	}
	binary := filepath.Join(t.TempDir(), "push-bridge")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", binary, "./cmd/push-bridge")
	build.Dir = bridgeDir
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build bridge: %v\n%s", err, output)
	}
	sealer, err := token.New(strings.Repeat("07", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	relay := httptest.NewServer(New(Options{Sealer: sealer, DryRun: true}))
	defer relay.Close()
	resp, err := relay.Client().Post(relay.URL+"/v1/enroll", "application/json",
		strings.NewReader(`{"platform":"fcm","deviceToken":"test-device","bundleId":"com.example.app"}`))
	if err != nil {
		t.Fatal(err)
	}
	var enrollment token.Enrollment
	err = json.NewDecoder(resp.Body).Decode(&enrollment)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 201 {
		t.Fatalf("enrollment: %d, %v", resp.StatusCode, err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	listener.Close()
	bridge := exec.CommandContext(t.Context(), binary)
	bridge.Env = []string{
		"RELAY_URL=" + relay.URL, "ACCOUNT_ID=desk", "ROUTE_TOKEN=" + enrollment.RouteToken,
		"WAKE_SECRET=" + enrollment.WakeSecret, "BRIDGE_SECRET=hook-key", "LISTEN_ADDR=" + addr,
	}
	if err := bridge.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { bridge.Process.Kill(); bridge.Wait() }()
	base := "http://" + addr
	client := &http.Client{Timeout: time.Second}
	ready := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
		resp, err := client.Get(base + "/healthz")
		if err == nil {
			resp.Body.Close()
			ready = resp.StatusCode == 204
			break
		}
	}
	if !ready {
		t.Fatal("bridge did not start")
	}
	for _, event := range []string{"incoming_call", "cancel_call"} {
		body, _ := json.Marshal(map[string]string{"event": event, "callId": "pbx-call", "accountId": "desk"})
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/hook/incoming", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Bridge-Secret", "hook-key")
		response, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, response.Body)
		response.Body.Close()
		if response.StatusCode != 204 {
			t.Fatalf("relay rejected bridge %s request: bridge returned %d", event, response.StatusCode)
		}
	}
}

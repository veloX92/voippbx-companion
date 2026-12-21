package fcm

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/voippbx/push-relay/internal/provider"
	"github.com/voippbx/push-relay/internal/server"
	"github.com/voippbx/push-relay/internal/token"
)

// Run the two halves in separate containers sharing an isolated loopback network.
func TestLoadRelay(t *testing.T) {
	if os.Getenv("RELAY_LOAD_TEST") != "1" {
		t.Skip("opt-in load test")
	}
	sealer, err := token.New(strings.Repeat("07", 32), "")
	if err != nil {
		t.Fatal(err)
	}
	sender := &Client{project: "test", token: "test", expiry: time.Now().Add(time.Hour), endpoint: "http://127.0.0.1:19091", http: provider.NewClient()}
	h := server.New(server.Options{Sealer: sealer, TrustForwardedIP: true, FCM: sender, StripCallerMeta: true, EnrollKey: "test"})
	t.Fatal(http.ListenAndServe("127.0.0.1:19090", h))
}

func TestLoadClients(t *testing.T) {
	if os.Getenv("RELAY_LOAD_TEST") != "1" {
		t.Skip("opt-in load test")
	}
	var delivered, connections atomic.Int64
	listener, err := net.Listen("tcp", "127.0.0.1:19091")
	if err != nil {
		t.Fatal(err)
	}
	mock := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload struct {
			Message struct {
				Token string
				Data  map[string]string
			}
		}
		if json.NewDecoder(r.Body).Decode(&payload) != nil || r.Header.Get("Authorization") != "Bearer test" || payload.Message.Data["event"] != "incoming_call" || payload.Message.Token != payload.Message.Data["accountId"] {
			w.WriteHeader(400)
			return
		}
		time.Sleep(100 * time.Millisecond)
		delivered.Add(1)
		io.WriteString(w, `{"name":"projects/test/messages/1"}`)
	}), ConnState: func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			connections.Add(1)
		}
	}}
	go mock.Serve(listener)
	defer mock.Close()
	transport := &http.Transport{MaxIdleConnsPerHost: 2048}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: 15 * time.Second}
	routes := make([]token.Enrollment, 8192)
	offset := 0
	run := func(label string, n, count int) {
		start := time.Now()
		durations := make([]time.Duration, count)
		codes := make([]int, count)
		var wg sync.WaitGroup
		for worker := range n {
			wg.Go(func() {
				for i := worker; i < count; i += n {
					if label == "paced" {
						time.Sleep(time.Until(start.Add(time.Duration(i) * 10 * time.Millisecond)))
					}
					id := (offset + i) % len(routes)
					ip := fmt.Sprintf("10.0.%d.%d", id/256, id%256)
					if label == "oneIP" {
						ip = "192.0.2.1"
					}
					device := fmt.Sprintf("test-%d", id)
					path := "/v1/enroll"
					body, _ := json.Marshal(token.Device{Platform: "fcm", DeviceToken: device, BundleID: "com.voippbx.voippbx"})
					if label != "enroll" {
						path = "/v1/wake"
						body, _ = json.Marshal(map[string]string{"routeToken": routes[id].RouteToken, "event": "incoming_call", "callId": fmt.Sprintf("%s-%d-%d", label, n, i), "accountId": device})
					}
					req, _ := http.NewRequest("POST", "http://127.0.0.1:19090"+path, bytes.NewReader(body))
					req.Header.Set("X-Real-IP", ip)
					req.Header.Set("X-VoipPBX-App-Key", "test")
					if label != "enroll" {
						stamp := strconv.FormatInt(time.Now().Unix(), 10)
						mac := hmac.New(sha256.New, []byte(routes[id].WakeSecret))
						mac.Write([]byte(stamp + "."))
						mac.Write(body)
						req.Header.Set("X-VoipPBX-Timestamp", stamp)
						req.Header.Set("X-VoipPBX-Signature", hex.EncodeToString(mac.Sum(nil)))
					}
					before := time.Now()
					res, err := client.Do(req)
					if err == nil {
						data, readErr := io.ReadAll(res.Body)
						res.Body.Close()
						codes[i] = res.StatusCode
						if readErr != nil || (res.StatusCode == 201 && (json.Unmarshal(data, &routes[id]) != nil || routes[id].WakeSecret == "")) || (res.StatusCode == 200 && !bytes.Contains(data, []byte(`"accepted":true`))) {
							codes[i] = -1
						}
					}
					durations[i] = time.Since(before)
				}
			})
		}
		wg.Wait()
		offset += count
		elapsed := time.Since(start)
		slices.Sort(durations)
		hist := map[int]int{}
		for _, code := range codes {
			hist[code]++
		}
		t.Logf("%s clients=%d codes=%v accepted/s=%.0f p95=%v p99=%v providerConnections=%d", label, n, hist, float64(hist[200]+hist[201])/elapsed.Seconds(), durations[count*95/100], durations[count*99/100], connections.Swap(0))
		if delivered.Swap(0) != int64(hist[200]) {
			t.Error("delivery mismatch")
		}
		if label == "enroll" {
			if hist[201] != count {
				t.Fatal("enrollment failed")
			}
		} else if label == "oneIP" {
			if hist[200] == 0 || hist[429] == 0 || hist[429]+hist[200] != count {
				t.Error("unexpected single-IP results")
			}
		} else if hist[200] != count {
			t.Error("wake failed")
		}
	}
	run("enroll", 64, len(routes))
	run("oneIP", 64, 64)
	for _, n := range []int{32, 128, 256, 512, 1024, 2048} {
		run("wake", n, n*4)
	}
	run("paced", 64, 3000)
}

package relayclient

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSignedRetriesAndDeduplication(t *testing.T) {
	const secret = "test-key"
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		stamp := r.Header.Get("X-VoipPBX-Timestamp")
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(stamp + "."))
		mac.Write(body)
		if err != nil || r.URL.Path != "/v1/wake" || r.Header.Get("Authorization") != "" ||
			r.Header.Get("X-VoipPBX-Signature") != hex.EncodeToString(mac.Sum(nil)) {
			t.Error("wake was not signed over the transmitted body")
		}
		if attempts.Add(1) == 1 {
			w.WriteHeader(502)
			return
		}
		w.WriteHeader(204)
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	route := Route{Token: "test-route", Secret: secret}
	wake := Wake{AccountID: "desk", CallID: "call", Event: "incoming_call"}
	for range 2 {
		if err := client.Send(t.Context(), route, wake); err != nil {
			t.Fatal(err)
		}
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected one retry and retransmission deduplication, got %d attempts", attempts.Load())
	}
}

func TestRetriesAreBoundedAtThreeAttempts(t *testing.T) {
	var attempts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		attempts.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer server.Close()
	client, err := New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	err = client.Send(t.Context(), Route{Token: "route", Secret: "secret"}, Wake{AccountID: "desk", Event: "mwi"})
	if err == nil {
		t.Fatal("expected bounded retry failure")
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected three attempts, got %d", attempts.Load())
	}
}

package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/voippbx/push-bridge/internal/relayclient"
)

type recordingSender struct {
	route relayclient.Route
	wake  relayclient.Wake
}

func (s *recordingSender) Send(_ context.Context, route relayclient.Route, wake relayclient.Wake) error {
	s.route, s.wake = route, wake
	return nil
}

func TestWebhookValidatesLANSecretAndForwardsWake(t *testing.T) {
	sender := new(recordingSender)
	route := relayclient.Route{Token: "route-token", Secret: "wake-secret"}
	handler := New("lan-secret", map[string]relayclient.Route{"desk": route}, sender)
	wake := relayclient.Wake{AccountID: "desk", CallID: "call-1", SIPCallID: "handset-leg", Event: "cancel_call"}
	body, err := json.Marshal(wake)
	if err != nil {
		t.Fatal(err)
	}
	request := func(secret string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/hook/incoming", bytes.NewReader(body))
		req.Header.Set("X-Bridge-Secret", secret)
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, req)
		return recorder
	}
	if response := request("wrong"); response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong secret status: %d", response.Code)
	}
	if response := request("lan-secret"); response.Code != http.StatusNoContent {
		t.Fatalf("valid secret status: %d", response.Code)
	}
	if sender.route != route || sender.wake != wake {
		t.Fatalf("unexpected forwarded wake: route=%+v wake=%+v", sender.route, sender.wake)
	}
}

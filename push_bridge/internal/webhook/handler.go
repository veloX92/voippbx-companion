package webhook

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"

	"github.com/voippbx/push-bridge/internal/relayclient"
)

type Sender interface {
	Send(context.Context, relayclient.Route, relayclient.Wake) error
}

func New(secret string, routes map[string]relayclient.Route, sender Sender) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("POST /hook/incoming", func(w http.ResponseWriter, r *http.Request) {
		if secret != "" {
			got, want := sha256.Sum256([]byte(r.Header.Get("X-Bridge-Secret"))), sha256.Sum256([]byte(secret))
			if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
				http.Error(w, "invalid bridge secret", http.StatusUnauthorized)
				return
			}
		}
		var event relayclient.Wake
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&event) != nil || decoder.Decode(new(any)) != io.EOF {
			http.Error(w, "invalid webhook", http.StatusBadRequest)
			return
		}
		if event.Event == "" {
			event.Event = "incoming_call"
		}
		switch event.Event {
		case "incoming_call", "cancel_call":
			if event.CallID == "" {
				http.Error(w, "missing callId", http.StatusBadRequest)
				return
			}
		case "mwi", "alert":
		default:
			http.Error(w, "unsupported event", http.StatusBadRequest)
			return
		}
		route, ok := routes[event.AccountID]
		if !ok {
			http.Error(w, "unknown account", http.StatusNotFound)
			return
		}
		if sender.Send(r.Context(), route, event) != nil {
			http.Error(w, "wake failed", http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

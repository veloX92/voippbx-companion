package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/voippbx/sip-push-proxy/internal/netguard"
	"github.com/voippbx/sip-push-proxy/internal/relay"
	"github.com/voippbx/sip-push-proxy/internal/server"
	"github.com/voippbx/sip-push-proxy/internal/store"
)

func envInt(key string, fallback int) int {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			return v
		}
	}
	return fallback
}

func run() error {
	relayURL := strings.TrimSpace(os.Getenv("RELAY_URL"))
	if relayURL == "" {
		return errors.New("RELAY_URL must be set")
	}
	sender, err := relay.New(relayURL, os.Getenv("STRIP_CALLER_METADATA") != "false")
	if err != nil {
		return err
	}
	st, err := store.Open(
		strings.TrimSpace(os.Getenv("PROXY_STORE_PATH")),
		strings.TrimSpace(os.Getenv("PROXY_STORE_KEY")),
		strings.TrimSpace(os.Getenv("PROXY_PREVIOUS_STORE_KEY")),
	)
	if err != nil {
		return err
	}
	opts := server.Options{
		PublicEdge:        os.Getenv("PUBLIC_EDGE_MODE") == "true",
		AppKey:            os.Getenv("PROXY_APP_KEY"),
		Store:             st,
		Sender:            sender,
		Guard:             netguard.Guard{},
		ContactHost:       strings.TrimSpace(os.Getenv("SIP_CONTACT_HOST")),
		Hold:              time.Duration(envInt("WAKE_HOLD_SECONDS", 15)) * time.Second,
		RegistrationTTL:   time.Duration(envInt("REGISTRATION_TTL_HOURS", 168)) * time.Hour,
		MaxAuthFailures:   envInt("MAX_AUTH_FAILURES", 2),
		MaxRegistrations:  envInt("MAX_REGISTRATIONS", 2000),
		MaxPerIP:          envInt("MAX_REGISTRATIONS_PER_IP", 10),
		TrustCloudflareIP: os.Getenv("TRUST_CLOUDFLARE_IP") == "true",
		TrustForwardedIP:  os.Getenv("TRUST_FORWARDED_IP") == "true",
	}
	for _, envKey := range []string{"TRUST_CLOUDFLARE_PROXY_CIDRS", "TRUST_PROXY_CIDRS"} {
		for _, raw := range strings.Split(os.Getenv(envKey), ",") {
			if raw = strings.TrimSpace(raw); raw != "" {
				prefix, err := netip.ParsePrefix(raw)
				if err != nil {
					return errors.New("invalid " + envKey)
				}
				opts.TrustedProxyCIDRs = append(opts.TrustedProxyCIDRs, prefix)
			}
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	manager, handler := server.New(ctx, opts)
	addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if addr == "" {
		addr = ":8082"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		<-ctx.Done()
		manager.StopAll()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

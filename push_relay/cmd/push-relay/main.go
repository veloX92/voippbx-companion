package main

import (
	"context"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/voippbx/push-relay/internal/apns"
	"github.com/voippbx/push-relay/internal/fcm"
	"github.com/voippbx/push-relay/internal/provider"
	"github.com/voippbx/push-relay/internal/server"
	"github.com/voippbx/push-relay/internal/token"
)

func credential(pathKey, encodedKey string) ([]byte, error) {
	if file := os.Getenv(pathKey); file != "" {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, errors.New("cannot read " + pathKey)
		}
		return data, nil
	}
	if value := os.Getenv(encodedKey); value != "" {
		data, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, errors.New("cannot decode " + encodedKey)
		}
		return data, nil
	}
	return nil, nil
}

func run() error {
	sealer, err := token.New(os.Getenv("RELAY_TOKEN_KEY"), os.Getenv("RELAY_PREVIOUS_TOKEN_KEY"))
	if err != nil {
		return err
	}
	client := provider.NewClient()
	opts := server.Options{
		PublicEdge:        os.Getenv("PUBLIC_EDGE_MODE") == "true",
		Sealer:            sealer,
		EnrollKey:         os.Getenv("ENROLL_APP_KEY"),
		TrustCloudflareIP: os.Getenv("TRUST_CLOUDFLARE_IP") == "true",
		TrustForwardedIP:  os.Getenv("TRUST_FORWARDED_IP") == "true",
		DryRun:            os.Getenv("DRY_RUN_MODE") == "true",
		StripCallerMeta:   os.Getenv("STRIP_CALLER_METADATA") != "false",
	}
	for _, bundle := range strings.Split(os.Getenv("ENROLL_BUNDLE_IDS"), ",") {
		if bundle = strings.TrimSpace(bundle); bundle != "" {
			if opts.EnrollBundleIDs == nil {
				opts.EnrollBundleIDs = make(map[string]bool)
			}
			opts.EnrollBundleIDs[bundle] = true
		}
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
	if !opts.DryRun && len(opts.EnrollBundleIDs) == 0 {
		opts.EnrollBundleIDs = map[string]bool{"com.voippbx.voippbx": true}
	}
	if !opts.DryRun {
		p8, err := credential("APNS_KEY_PATH", "APNS_KEY_BASE64")
		if err != nil {
			return err
		}
		if len(p8) > 0 {
			c, err := apns.New(p8, os.Getenv("APNS_KEY_ID"), os.Getenv("APNS_TEAM_ID"), client)
			if err != nil {
				return err
			}
			opts.APNs = c
		}
		sandboxKey, err := credential("APNS_SANDBOX_KEY_PATH", "APNS_SANDBOX_KEY_BASE64")
		if err != nil {
			return err
		}
		if len(sandboxKey) > 0 {
			c, err := apns.New(sandboxKey, os.Getenv("APNS_SANDBOX_KEY_ID"), os.Getenv("APNS_TEAM_ID"), client)
			if err != nil {
				return err
			}
			opts.APNsSandbox = c
		}
		account, err := credential("FCM_SERVICE_ACCOUNT_PATH", "FCM_SERVICE_ACCOUNT_BASE64")
		if err != nil {
			return err
		}
		if len(account) > 0 {
			c, err := fcm.New(account, client)
			if err != nil {
				return err
			}
			opts.FCM = c
		}
		if opts.APNs == nil && opts.APNsSandbox == nil && opts.FCM == nil {
			return errors.New("configure APNs, FCM or DRY_RUN_MODE")
		}
	}
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := &http.Server{Addr: addr, Handler: server.New(opts), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return srv.Shutdown(shutdown)
	}
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

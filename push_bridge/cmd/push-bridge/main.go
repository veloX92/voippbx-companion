package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/voippbx/push-bridge/internal/relayclient"
	"github.com/voippbx/push-bridge/internal/sipwatcher"
	"github.com/voippbx/push-bridge/internal/webhook"
)

type settings struct {
	RelayURL     string                       `json:"relayUrl"`
	BridgeSecret string                       `json:"bridgeSecret"`
	ListenAddr   string                       `json:"listenAddr"`
	Routes       map[string]relayclient.Route `json:"routes"`
	SIP          []sipwatcher.Config          `json:"sip"`
}

func positiveEnv(key string, fallback, maxValue int) (int, error) {
	raw := os.Getenv(key)
	if raw == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > maxValue {
		return 0, errors.New("invalid " + key)
	}
	return n, nil
}

func run() error {
	var config settings
	if path := os.Getenv("BRIDGE_CONFIG"); path != "" {
		file, err := os.Open(path)
		if err != nil {
			return errors.New("cannot open bridge configuration")
		}
		defer file.Close()
		decoder := json.NewDecoder(file)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&config); err != nil {
			return errors.New("invalid bridge configuration; use JSON syntax")
		}
	}
	if value := os.Getenv("RELAY_URL"); value != "" {
		config.RelayURL = value
	}
	if value := os.Getenv("BRIDGE_SECRET"); value != "" {
		config.BridgeSecret = value
	}
	if value := os.Getenv("LISTEN_ADDR"); value != "" {
		config.ListenAddr = value
	}
	if config.ListenAddr == "" {
		config.ListenAddr = ":8081"
	}
	if config.Routes == nil {
		config.Routes = make(map[string]relayclient.Route)
	}
	if account := os.Getenv("ACCOUNT_ID"); account != "" {
		config.Routes[account] = relayclient.Route{Token: os.Getenv("ROUTE_TOKEN"), Secret: os.Getenv("WAKE_SECRET"), AlertToken: os.Getenv("ALERT_ROUTE_TOKEN"), AlertSecret: os.Getenv("ALERT_WAKE_SECRET")}
	}
	for _, route := range config.Routes {
		if route.Token == "" || route.Secret == "" || (route.AlertToken == "") != (route.AlertSecret == "") {
			return errors.New("incomplete route credentials")
		}
	}
	maxFailures, err := positiveEnv("MAX_AUTH_FAILURES", 2, 10)
	if err != nil {
		return err
	}
	holdSeconds, err := positiveEnv("WAKE_HOLD_SECONDS", 15, 25)
	if err != nil {
		return err
	}
	stripCallerMeta := os.Getenv("STRIP_CALLER_METADATA") == "true" || os.Getenv("SEND_CALLER_METADATA") != "true"
	client, err := relayclient.New(config.RelayURL)
	if err != nil {
		return err
	}
	var sender interface {
		Send(context.Context, relayclient.Route, relayclient.Wake) error
	} = client
	if stripCallerMeta {
		sender = metadataStrippingSender{next: client}
	}
	var watchers []*sipwatcher.Watcher
	for _, profile := range config.SIP {
		route, ok := config.Routes[profile.AccountID]
		if !ok {
			return errors.New("SIP watcher has no wake route")
		}
		profile.Route, profile.MaxAuthFailures, profile.Hold = route, maxFailures, time.Duration(holdSeconds)*time.Second
		w, err := sipwatcher.New(profile, sender)
		if err != nil {
			return err
		}
		watchers = append(watchers, w)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	reset := make(chan os.Signal, 1)
	signal.Notify(reset, syscall.SIGHUP)
	defer signal.Stop(reset)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-reset:
				for _, w := range watchers {
					w.Reset()
				}
			}
		}
	}()
	for _, w := range watchers {
		go w.Run(ctx)
	}
	srv := &http.Server{Addr: config.ListenAddr, Handler: webhook.New(config.BridgeSecret, config.Routes, sender), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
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

type metadataStrippingSender struct {
	next *relayclient.Client
}

func (m metadataStrippingSender) Send(ctx context.Context, route relayclient.Route, wake relayclient.Wake) error {
	wake.CallerNumber = ""
	wake.CallerName = ""
	return m.next.Send(ctx, route, wake)
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

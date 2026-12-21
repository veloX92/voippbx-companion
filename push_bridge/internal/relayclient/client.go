package relayclient

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Route struct {
	Token       string `json:"routeToken"`
	Secret      string `json:"wakeSecret"`
	AlertToken  string `json:"alertRouteToken"`
	AlertSecret string `json:"alertWakeSecret"`
}

type Wake struct {
	CallID       string `json:"callId"`
	SIPCallID    string `json:"sipCallId,omitempty"`
	AccountID    string `json:"accountId"`
	CallerNumber string `json:"callerNumber,omitempty"`
	CallerName   string `json:"callerName,omitempty"`
	Event        string `json:"event"`
}

type Client struct {
	base      string
	http      *http.Client
	mu        sync.Mutex
	entries   map[wakeKey]time.Time
	nextSweep time.Time
}

type wakeKey struct{ token, account, call, event string }

func New(base string) (*Client, error) {
	parsed, err := url.Parse(base)
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Scheme != "https" && !(parsed.Scheme == "http" && (parsed.Hostname() == "localhost" || parsed.Hostname() == "127.0.0.1" || parsed.Hostname() == "::1"))) {
		return nil, errors.New("relay URL must use HTTPS or loopback HTTP")
	}
	return &Client{base: strings.TrimRight(parsed.String(), "/"), http: &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, entries: make(map[wakeKey]time.Time)}, nil
}

func (c *Client) Send(ctx context.Context, route Route, wake Wake) error {
	if wake.Event != "incoming_call" && route.AlertToken != "" {
		route.Token, route.Secret = route.AlertToken, route.AlertSecret
	}
	if route.Token == "" || route.Secret == "" {
		return errors.New("missing route credentials")
	}
	key := wakeKey{route.Token, wake.AccountID, wake.CallID, wake.Event}
	if wake.CallID != "" {
		c.mu.Lock()
		now := time.Now()
		if !now.Before(c.nextSweep) {
			for k, expiry := range c.entries {
				if !expiry.After(now) {
					delete(c.entries, k)
				}
			}
			c.nextSweep = now.Add(time.Minute)
		}
		if c.entries[key].After(now) {
			c.mu.Unlock()
			return nil
		}
		if len(c.entries) >= 4096 {
			c.mu.Unlock()
			return errors.New("wake queue full")
		}
		c.entries[key] = now.Add(90 * time.Second)
		c.mu.Unlock()
	}
	err := c.send(ctx, route, wake)
	if err != nil && wake.CallID != "" {
		c.mu.Lock()
		delete(c.entries, key)
		c.mu.Unlock()
	}
	return err
}

func (c *Client) send(ctx context.Context, route Route, wake Wake) error {
	body, err := json.Marshal(struct {
		Wake
		RouteToken string `json:"routeToken"`
	}{wake, route.Token})
	if err != nil {
		return err
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(route.Secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	signature := hex.EncodeToString(mac.Sum(nil))
	for attempt := 0; attempt < 3; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/wake", bytes.NewReader(body))
		if err != nil {
			return errors.New("invalid wake request")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-VoipPBX-Timestamp", timestamp)
		req.Header.Set("X-VoipPBX-Signature", signature)
		resp, err := c.http.Do(req)
		if err != nil {
			return errors.New("relay transport failed")
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 8192))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		if resp.StatusCode < 500 || attempt == 2 {
			return fmt.Errorf("relay returned %d", resp.StatusCode)
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 200 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	return errors.New("relay delivery failed")
}

package relay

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
	"time"
)

type Route struct {
	RouteToken      string
	WakeSecret      string
	AlertRouteToken string
	AlertWakeSecret string
}

type Wake struct {
	Event        string
	CallID       string
	AccountID    string
	CallerNumber string
	CallerName   string
}

type Client struct {
	base            string
	stripCallerMeta bool
	http            *http.Client
}

func New(baseURL string, stripCallerMeta bool) (*Client, error) {
	parsed, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || parsed.Host == "" || (parsed.Scheme != "https" && !(parsed.Scheme == "http" && isLoopbackHost(parsed.Hostname()))) {
		return nil, errors.New("RELAY_URL must be an HTTPS URL")
	}
	return &Client{
		base:            strings.TrimRight(parsed.String(), "/"),
		stripCallerMeta: stripCallerMeta,
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func isLoopbackHost(h string) bool {
	return h == "localhost" || h == "127.0.0.1" || h == "::1"
}

func (c *Client) Send(ctx context.Context, route Route, wake Wake) error {
	token, secret := route.RouteToken, route.WakeSecret
	if wake.Event != "incoming_call" && route.AlertRouteToken != "" && route.AlertWakeSecret != "" {
		token, secret = route.AlertRouteToken, route.AlertWakeSecret
	}
	if token == "" || secret == "" {
		return errors.New("missing relay route credentials")
	}
	payload := map[string]string{
		"routeToken": token,
		"event":      wake.Event,
		"callId":     wake.CallID,
		"accountId":  wake.AccountID,
	}
	if !c.stripCallerMeta {
		if wake.CallerNumber != "" {
			payload["callerNumber"] = wake.CallerNumber
		}
		if wake.CallerName != "" {
			payload["callerName"] = wake.CallerName
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stamp + "."))
	mac.Write(body)
	sig := hex.EncodeToString(mac.Sum(nil))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/wake", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-VoipPBX-Timestamp", stamp)
	req.Header.Set("X-VoipPBX-Signature", sig)

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("relay returned HTTP %d", resp.StatusCode)
	}
	return nil
}

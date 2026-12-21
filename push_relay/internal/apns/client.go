package apns

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/voippbx/push-relay/internal/provider"
	"github.com/voippbx/push-relay/internal/token"
)

type Client struct {
	key                 *ecdsa.PrivateKey
	keyID, teamID       string
	http                *http.Client
	production, sandbox string
	mu                  sync.Mutex
	jwt                 string
	signedAt            time.Time
}

func New(p8 []byte, keyID, teamID string, client *http.Client) (*Client, error) {
	block, _ := pem.Decode(p8)
	if block == nil || keyID == "" || teamID == "" {
		return nil, errors.New("invalid APNs key configuration")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid APNs key")
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, errors.New("APNs requires ECDSA P-256")
	}
	return &Client{key: key, keyID: keyID, teamID: teamID, http: client, production: "https://api.push.apple.com", sandbox: "https://api.sandbox.push.apple.com"}, nil
}

func (c *Client) bearer(now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.jwt != "" && now.Sub(c.signedAt) < 45*time.Minute {
		return c.jwt, nil
	}
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": c.keyID})
	claims, _ := json.Marshal(map[string]any{"iss": c.teamID, "iat": now.Unix()})
	enc := base64.RawURLEncoding.EncodeToString
	input := enc(header) + "." + enc(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	if err != nil {
		return "", err
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	c.jwt, c.signedAt = input+"."+enc(signature), now
	return c.jwt, nil
}

func (c *Client) Send(ctx context.Context, device token.Device, data map[string]string) error {
	event := data["event"]
	now := time.Now()
	pushType, topic, priority := "background", device.BundleID, "5"
	aps := map[string]any{"content-available": 1}
	switch event {
	case "incoming_call":
		if device.Platform != "apns_voip" {
			return errors.New("incoming call requires a PushKit route")
		}
		pushType, topic, priority = "voip", topic+".voip", "10"
	case "cancel_call", "mwi", "alert":
		if device.Platform != "apns_alert" {
			return errors.New("event requires a standard APNs route")
		}
		if event == "alert" {
			pushType, priority = "alert", "10"
			aps["alert"] = "VoipPBX"
		}
	default:
		return errors.New("unsupported APNs event")
	}
	body := make(map[string]any, len(data)+1)
	for key, value := range data {
		body[key] = value
	}
	body["aps"] = aps
	encoded, err := json.Marshal(body)
	if err != nil {
		return err
	}
	jwt, err := c.bearer(now)
	if err != nil {
		return err
	}
	endpoint := c.production
	if device.Sandbox {
		endpoint = c.sandbox
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/3/device/"+url.PathEscape(device.DeviceToken), bytes.NewReader(encoded))
	if err != nil {
		return errors.New("invalid APNs request")
	}
	req.Header.Set("authorization", "bearer "+jwt)
	req.Header.Set("content-type", "application/json")
	req.Header.Set("apns-push-type", pushType)
	req.Header.Set("apns-topic", topic)
	req.Header.Set("apns-priority", priority)
	req.Header.Set("apns-expiration", strconv.FormatInt(now.Add(25*time.Second).Unix(), 10))
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("APNs transport failed")
	}
	defer provider.Finish(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("APNs returned %d", resp.StatusCode)
	}
	return nil
}

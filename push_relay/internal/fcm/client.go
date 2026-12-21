package fcm

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/voippbx/push-relay/internal/provider"
	"github.com/voippbx/push-relay/internal/token"
)

const scope = "https://www.googleapis.com/auth/firebase.messaging"
const googleOAuth = "https://oauth2.googleapis.com/token"

var projectPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

type Client struct {
	key                                *rsa.PrivateKey
	project, email, tokenURL, endpoint string
	http                               *http.Client
	mu                                 sync.Mutex
	token                              string
	expiry                             time.Time
}

func New(config []byte, client *http.Client) (*Client, error) {
	var data struct {
		Project    string `json:"project_id"`
		Email      string `json:"client_email"`
		PrivateKey string `json:"private_key"`
	}
	if err := json.Unmarshal(config, &data); err != nil || !projectPattern.MatchString(data.Project) || data.Email == "" {
		return nil, errors.New("invalid FCM service account")
	}
	block, _ := pem.Decode([]byte(data.PrivateKey))
	if block == nil {
		return nil, errors.New("invalid FCM key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("invalid FCM key")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("FCM requires an RSA key")
	}
	return &Client{key: key, project: data.Project, email: data.Email, tokenURL: googleOAuth, endpoint: "https://fcm.googleapis.com", http: client}, nil
}

func (c *Client) accessToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if now.Add(time.Minute).Before(c.expiry) {
		return c.token, nil
	}
	claims, _ := json.Marshal(map[string]any{"iss": c.email, "scope": scope, "aud": c.tokenURL, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	enc := base64.RawURLEncoding.EncodeToString
	input := enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc(claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {input + "." + enc(signature)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", errors.New("invalid OAuth request")
	}
	req.Header.Set("content-type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", errors.New("OAuth transport failed")
	}
	defer provider.Finish(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("OAuth returned %d", resp.StatusCode)
	}
	var result struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&result); err != nil || result.AccessToken == "" || result.ExpiresIn <= 0 {
		return "", errors.New("invalid OAuth response")
	}
	c.token, c.expiry = result.AccessToken, now.Add(time.Duration(result.ExpiresIn)*time.Second)
	return c.token, nil
}

func (c *Client) Send(ctx context.Context, device token.Device, data map[string]string) error {
	access, err := c.accessToken(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(map[string]any{"message": map[string]any{"token": device.DeviceToken, "data": data, "android": map[string]string{"priority": "HIGH", "ttl": "25s"}}})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+"/v1/projects/"+c.project+"/messages:send", bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid FCM request")
	}
	req.Header.Set("authorization", "Bearer "+access)
	req.Header.Set("content-type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("FCM transport failed")
	}
	defer provider.Finish(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("FCM returned %d", resp.StatusCode)
	}
	return nil
}

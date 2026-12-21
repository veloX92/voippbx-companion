package server

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/voippbx/push-relay/internal/ratelimit"
	"github.com/voippbx/push-relay/internal/token"
)

type Sender interface {
	Send(context.Context, token.Device, map[string]string) error
}

type Options struct {
	PublicEdge                                                   bool // Require an authenticated enrollment configuration and a trusted Cloudflare hop.
	Sealer                                                       *token.Sealer
	APNs, APNsSandbox, FCM                                       Sender
	EnrollKey                                                    string
	EnrollBundleIDs                                              map[string]bool
	TrustedProxyCIDRs                                            []netip.Prefix
	TrustCloudflareIP, TrustForwardedIP, DryRun, StripCallerMeta bool
}

func (o Options) senderFor(device token.Device) Sender {
	if device.Platform == "fcm" {
		return o.FCM
	}
	if device.Sandbox && o.APNsSandbox != nil {
		return o.APNsSandbox
	}
	return o.APNs
}

type server struct {
	Options
	ips, enrolls, routes, devices            *ratelimit.Limiter
	globalHealth, globalEnroll, globalWake   *ratelimit.Limiter
	mu                                       sync.Mutex
	replay                                   map[[sha256.Size]byte]time.Time
	nextSweep                                time.Time
}

var bundleID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,253}$`)

const skew = 300 * time.Second

func New(opts Options) http.Handler {
	s := &server{
		Options: opts,
		ips:     ratelimit.New(10000, 30, 3, 10*time.Minute),
		enrolls: ratelimit.New(10000, 6, 0.1, 30*time.Minute),
		routes:  ratelimit.New(10000, 10, 1, 10*time.Minute),
		replay:  make(map[[sha256.Size]byte]time.Time),
	}
	if opts.PublicEdge {
		s.devices = ratelimit.New(10000, 12, 0.2, 30*time.Minute)
		s.globalHealth = ratelimit.New(1, 20, 10, time.Minute)
		s.globalEnroll = ratelimit.New(1, 40, 20, time.Minute)
		s.globalWake = ratelimit.New(1, 200, 100, time.Minute)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { respond(w, http.StatusOK, map[string]bool{"ok": true}) })
	mux.HandleFunc("POST /v1/enroll", s.limited(s.enrolls, s.enroll))
	mux.HandleFunc("POST /v1/wake", s.limited(nil, s.wake))
	mux.HandleFunc("POST /v1/test-wake", s.limited(nil, s.wake))
	if !opts.PublicEdge {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(opts.EnrollKey) < 32 || len(opts.EnrollBundleIDs) == 0 || !opts.TrustCloudflareIP || len(opts.TrustedProxyCIDRs) == 0 {
			fail(w, http.StatusServiceUnavailable, "configuration unavailable")
			return
		}
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		client, clientErr := netip.ParseAddr(r.Header.Get("CF-Connecting-IP"))
		if err != nil || !s.trustedProxy(peer.Addr().String()) || clientErr != nil || client.Zone() != "" || !client.IsGlobalUnicast() || client.IsPrivate() {
			fail(w, http.StatusForbidden, "invalid proxy")
			return
		}
		limiter := s.globalHealth
		switch r.URL.Path {
		case "/v1/enroll":
			limiter = s.globalEnroll
		case "/v1/wake", "/v1/test-wake":
			limiter = s.globalWake
		}
		if !limiter.Allow("requests", time.Now()) {
			fail(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *server) limited(extra *ratelimit.Limiter, next func(http.ResponseWriter, *http.Request, time.Time)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip == "" {
			ip = r.RemoteAddr
		}
		if s.TrustCloudflareIP && s.trustedProxy(ip) {
			if parsed, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); err == nil {
				ip = parsed.Unmap().String()
				if s.PublicEdge && parsed.Unmap().Is6() {
					ip = netip.PrefixFrom(parsed, 64).Masked().String()
				}
			}
		} else if s.TrustForwardedIP && s.trustedProxy(ip) {
			if parsed, ok := parseForwardedIP(r); ok {
				ip = parsed.Unmap().String()
			}
		}
		now := time.Now()
		if !s.ips.Allow(ip, now) || (extra != nil && !extra.Allow(ip, now)) {
			fail(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next(w, r, now)
	}
}

func parseForwardedIP(r *http.Request) (netip.Addr, bool) {
	if raw := strings.TrimSpace(r.Header.Get("X-Real-IP")); raw != "" {
		if parsed, err := netip.ParseAddr(raw); err == nil {
			return parsed, true
		}
	}
	if raw := r.Header.Get("X-Forwarded-For"); raw != "" {
		parts := strings.Split(raw, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			if parsed, err := netip.ParseAddr(strings.TrimSpace(parts[i])); err == nil {
				return parsed, true
			}
		}
	}
	return netip.Addr{}, false
}

func (s *server) trustedProxy(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	for _, prefix := range s.TrustedProxyCIDRs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err == nil {
		return body, true
	}
	var limit *http.MaxBytesError
	if errors.As(err, &limit) {
		fail(w, http.StatusRequestEntityTooLarge, "request exceeds 8 KiB")
	} else {
		fail(w, http.StatusBadRequest, "invalid request body")
	}
	return nil, false
}

func decode(body []byte, to any) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	return decoder.Decode(to) == nil && decoder.Decode(new(any)) == io.EOF
}

func (s *server) enroll(w http.ResponseWriter, r *http.Request, now time.Time) {
	if s.EnrollKey != "" {
		actual := sha256.Sum256([]byte(r.Header.Get("X-VoipPBX-App-Key")))
		expected := sha256.Sum256([]byte(s.EnrollKey))
		if subtle.ConstantTimeCompare(actual[:], expected[:]) != 1 {
			fail(w, http.StatusUnauthorized, "invalid enrollment key")
			return
		}
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var device token.Device
	if !decode(body, &device) || !validDevice(device) {
		fail(w, http.StatusBadRequest, "invalid device")
		return
	}
	if len(s.EnrollBundleIDs) > 0 && !s.EnrollBundleIDs[device.BundleID] {
		fail(w, http.StatusForbidden, "bundle ID is not configured for enrollment")
		return
	}
	enrollment, err := s.Sealer.Enroll(device, now)
	if err != nil {
		fail(w, http.StatusInternalServerError, "enrollment failed")
		return
	}
	respond(w, http.StatusCreated, enrollment)
}

func validDevice(device token.Device) bool {
	if !bundleID.MatchString(device.BundleID) || strings.HasSuffix(device.BundleID, ".voip") {
		return false
	}
	switch device.Platform {
	case "apns_voip", "apns_alert":
		_, err := hex.DecodeString(device.DeviceToken)
		return err == nil && len(device.DeviceToken) >= 32 && len(device.DeviceToken) <= 256
	case "fcm":
		return len(device.DeviceToken) > 0 && len(device.DeviceToken) <= 2048 && !strings.ContainsAny(device.DeviceToken, " \r\n\t")
	default:
		return false
	}
}

type wake struct {
	RouteToken   string `json:"routeToken"`
	Event        string `json:"event"`
	CallID       string `json:"callId"`
	SIPCallID    string `json:"sipCallId,omitempty"`
	AccountID    string `json:"accountId"`
	CallerNumber string `json:"callerNumber"`
	CallerName   string `json:"callerName"`
}

func (s *server) wake(w http.ResponseWriter, r *http.Request, now time.Time) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var request wake
	if !decode(body, &request) || len(request.CallID) > 256 || len(request.SIPCallID) > 256 || len(request.AccountID) > 256 || len(request.CallerName) > 256 || len(request.CallerNumber) > 256 {
		fail(w, http.StatusBadRequest, "invalid wake")
		return
	}
	claims, err := s.Sealer.Open(request.RouteToken)
	if err != nil {
		fail(w, http.StatusUnauthorized, "invalid route credentials")
		return
	}
	timestamp := r.Header.Get("X-VoipPBX-Timestamp")
	signature := r.Header.Get("X-VoipPBX-Signature")
	secret, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	signed := timestamp != "" || signature != ""
	if !bearer && !signed || bearer && !claims.Verify(secret) {
		fail(w, http.StatusUnauthorized, "invalid route credentials")
		return
	}
	if s.PublicEdge && !signed {
		fail(w, http.StatusUnauthorized, "signed wake required")
		return
	}
	if !bearer {
		secret = claims.WakeSecret
	}
	test := r.URL.Path == "/v1/test-wake"
	if test != (request.Event == "test_wake") {
		fail(w, http.StatusBadRequest, "event incompatible with endpoint")
		return
	}
	if test {
		if !s.DryRun && claims.Platform == "apns_voip" {
			fail(w, http.StatusBadRequest, "synthetic PushKit test wakes are disabled in production")
			return
		}
		request.Event = "incoming_call"
	}
	event := request.Event
	switch event {
	case "incoming_call", "cancel_call":
		if request.CallID == "" || request.AccountID == "" {
			fail(w, http.StatusBadRequest, "callId and accountId required")
			return
		}
	case "mwi", "alert":
	default:
		fail(w, http.StatusBadRequest, "unsupported event")
		return
	}
	if (claims.Platform == "apns_voip" && event != "incoming_call") || (claims.Platform == "apns_alert" && event == "incoming_call") {
		fail(w, http.StatusBadRequest, "event incompatible with route")
		return
	}
	var release func()
	if signed {
		if secret == "" {
			fail(w, http.StatusUnauthorized, "invalid route credentials")
			return
		}
		release, ok = s.authorizeHMAC(now, secret, timestamp, signature, body)
		if !ok {
			fail(w, http.StatusUnauthorized, "invalid or replayed signature")
			return
		}
	}
	// Enrolling a device again must not bypass the destination budget.
	deviceToken := claims.DeviceToken
	if claims.Platform != "fcm" {
		deviceToken = strings.ToLower(deviceToken)
	}
	deviceHash := sha256.Sum256([]byte(deviceToken))
	if !s.routes.Allow(request.RouteToken, now) || (s.PublicEdge && !s.devices.Allow(string(deviceHash[:]), now)) {
		if release != nil {
			release()
		}
		fail(w, http.StatusTooManyRequests, "route rate limit exceeded")
		return
	}
	started := time.Now()
	if !s.DryRun {
		sender := s.senderFor(claims.Device)
		if sender == nil {
			if release != nil {
				release()
			}
			fail(w, http.StatusServiceUnavailable, "push provider unavailable")
			return
		}
		data := map[string]string{"event": event, "callId": request.CallID, "accountId": request.AccountID}
		if !s.StripCallerMeta {
			if request.CallerNumber != "" {
				data["callerNumber"] = request.CallerNumber
			}
			if request.CallerName != "" {
				data["callerName"] = request.CallerName
			}
		}
		if request.SIPCallID != "" {
			data["sipCallId"] = request.SIPCallID
		}
		if test {
			data["test"] = "true"
		}
		if err := sender.Send(r.Context(), claims.Device, data); err != nil {
			if release != nil {
				release()
			}
			fail(w, http.StatusBadGateway, "push provider delivery failed")
			return
		}
	}
	respond(w, http.StatusOK, map[string]any{"accepted": true, "dryRun": s.DryRun, "latencyMs": time.Since(started).Milliseconds()})
}

func (s *server) authorizeHMAC(now time.Time, secret, timestamp, signature string, body []byte) (func(), bool) {
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || strconv.FormatInt(seconds, 10) != timestamp {
		return nil, false
	}
	signedAt := time.Unix(seconds, 0)
	if signedAt.Before(now.Truncate(time.Second).Add(-skew)) || signedAt.After(now.Add(skew)) {
		return nil, false
	}
	supplied, err := hex.DecodeString(signature)
	if err != nil {
		return nil, false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	expected := mac.Sum(nil)
	if !hmac.Equal(supplied, expected) {
		return nil, false
	}
	key := [sha256.Size]byte(expected)
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.nextSweep) {
		for k, expiry := range s.replay {
			if !now.Before(expiry) {
				delete(s.replay, k)
			}
		}
		s.nextSweep = now.Add(time.Minute)
	}
	if s.replay[key].After(now) || len(s.replay) >= 65536 {
		return nil, false
	}
	s.replay[key] = signedAt.Add(skew + time.Second)
	return func() { s.mu.Lock(); delete(s.replay, key); s.mu.Unlock() }, true
}

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, reason string) {
	respond(w, status, map[string]string{"error": reason})
}

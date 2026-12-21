package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/voippbx/sip-push-proxy/internal/netguard"
	"github.com/voippbx/sip-push-proxy/internal/ratelimit"
	"github.com/voippbx/sip-push-proxy/internal/relay"
	"github.com/voippbx/sip-push-proxy/internal/sip"
	"github.com/voippbx/sip-push-proxy/internal/store"
)

type Options struct {
	PublicEdge        bool
	AppKey            string
	Store             *store.Store
	Sender            sip.Sender
	Guard             netguard.Guard
	ContactHost       string
	Hold              time.Duration
	RegistrationTTL   time.Duration
	MaxAuthFailures   int
	MaxRegistrations  int
	MaxPerIP          int
	TrustCloudflareIP bool
	TrustForwardedIP  bool
	TrustedProxyCIDRs []netip.Prefix
}

type running struct {
	watcher *sip.Watcher
	cancel  context.CancelFunc
}

type Manager struct {
	opts         Options
	parentCtx    context.Context
	mu           sync.Mutex
	watchers     map[string]*running
	ips          *ratelimit.Limiter
	creates      *ratelimit.Limiter
	globalHealth *ratelimit.Limiter
	globalAPI    *ratelimit.Limiter
}

func New(ctx context.Context, opts Options) (*Manager, http.Handler) {
	if opts.MaxRegistrations <= 0 {
		opts.MaxRegistrations = 2000
	}
	if opts.MaxPerIP <= 0 {
		opts.MaxPerIP = 10
	}
	if opts.Hold <= 0 {
		opts.Hold = 15 * time.Second
	}
	if opts.RegistrationTTL <= 0 {
		opts.RegistrationTTL = 7 * 24 * time.Hour
	}
	if opts.MaxAuthFailures <= 0 {
		opts.MaxAuthFailures = 2
	}
	m := &Manager{
		opts:         opts,
		parentCtx:    ctx,
		watchers:     make(map[string]*running),
		ips:          ratelimit.New(10000, 20, 2, 10*time.Minute),
		creates:      ratelimit.New(10000, 5, 0.05, 30*time.Minute),
		globalHealth: ratelimit.New(1, 20, 10, time.Minute),
		globalAPI:    ratelimit.New(1, 60, 20, time.Minute),
	}
	// Boot watchers for non-expired persisted registrations.
	_, _ = opts.Store.PurgeExpired(time.Now().Unix())
	for _, reg := range opts.Store.List() {
		_ = m.startWatcher(reg)
	}
	go m.reapLoop(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		respond(w, http.StatusOK, map[string]any{
			"ok":                  true,
			"activeRegistrations": opts.Store.Count(),
		})
	})
	mux.HandleFunc("POST /v1/registrations", m.limited(m.creates, m.create))
	mux.HandleFunc("GET /v1/registrations/{id}", m.limited(nil, m.status))
	mux.HandleFunc("PUT /v1/registrations/{id}", m.limited(nil, m.update))
	mux.HandleFunc("DELETE /v1/registrations/{id}", m.limited(nil, m.remove))

	if !opts.PublicEdge {
		return m, mux
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if len(opts.AppKey) < 32 || !opts.TrustCloudflareIP || len(opts.TrustedProxyCIDRs) == 0 {
			fail(w, http.StatusServiceUnavailable, "configuration unavailable")
			return
		}
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		client, clientErr := netip.ParseAddr(r.Header.Get("CF-Connecting-IP"))
		if err != nil || !m.trustedProxy(peer.Addr().String()) || clientErr != nil || client.Zone() != "" || !client.IsGlobalUnicast() || client.IsPrivate() {
			fail(w, http.StatusForbidden, "invalid proxy")
			return
		}
		limiter := m.globalAPI
		if r.URL.Path == "/healthz" {
			limiter = m.globalHealth
		}
		if !limiter.Allow("requests", time.Now()) {
			fail(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		mux.ServeHTTP(w, r)
	})
	return m, handler
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, run := range m.watchers {
		run.cancel()
		delete(m.watchers, id)
	}
}

func (m *Manager) reapLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			expired, _ := m.opts.Store.PurgeExpired(now.Unix())
			for _, id := range expired {
				m.stopWatcher(id)
			}
		}
	}
}

func (m *Manager) startWatcher(reg store.Registration) error {
	regID := reg.ID
	cfg := sip.Config{
		AccountID:       reg.AccountID,
		Address:         reg.Address,
		Domain:          reg.Domain,
		Transport:       reg.Transport,
		Username:        reg.Username,
		AuthUsername:    reg.AuthUsername,
		Password:        reg.Password,
		DigestRealm:     reg.DigestRealm,
		DigestAlgorithm: reg.DigestAlgorithm,
		DigestHA1:       reg.DigestHA1,
		OnPasswordScrubbed: func(realm, algorithm, ha1 string) {
			_ = m.opts.Store.ScrubPassword(regID, realm, algorithm, ha1)
		},
		TLSServerName:   reg.TLSServerName,
		ContactHost:     m.opts.ContactHost,
		Hold:            m.opts.Hold,
		MaxAuthFailures: m.opts.MaxAuthFailures,
		Guard:           m.opts.Guard,
		Route: relay.Route{
			RouteToken:      reg.RouteToken,
			WakeSecret:      reg.WakeSecret,
			AlertRouteToken: reg.AlertRouteToken,
			AlertWakeSecret: reg.AlertWakeSecret,
		},
	}
	w, err := sip.New(cfg, m.opts.Sender)
	if err != nil {
		return err
	}
	m.mu.Lock()
	if prev, ok := m.watchers[reg.ID]; ok {
		prev.cancel()
	}
	wCtx, cancel := context.WithCancel(m.parentCtx)
	m.watchers[reg.ID] = &running{watcher: w, cancel: cancel}
	m.mu.Unlock()
	go w.Run(wCtx)
	return nil
}

func (m *Manager) stopWatcher(id string) {
	m.mu.Lock()
	if run, ok := m.watchers[id]; ok {
		run.cancel()
		delete(m.watchers, id)
	}
	m.mu.Unlock()
}

func (m *Manager) watcherStatus(id string) sip.Status {
	m.mu.Lock()
	run, ok := m.watchers[id]
	m.mu.Unlock()
	if !ok {
		return sip.Status{State: "stopped"}
	}
	return run.watcher.Status()
}

type registrationRequest struct {
	AccountID       string `json:"accountId"`
	Address         string `json:"address"`
	Domain          string `json:"domain"`
	Transport       string `json:"transport"`
	Username        string `json:"username"`
	AuthUsername    string `json:"authUsername,omitempty"`
	Password        string `json:"password"`
	TLSServerName   string `json:"tlsServerName,omitempty"`
	RouteToken      string `json:"routeToken"`
	WakeSecret      string `json:"wakeSecret"`
	AlertRouteToken string `json:"alertRouteToken,omitempty"`
	AlertWakeSecret string `json:"alertWakeSecret,omitempty"`
}

func validateReq(ctx context.Context, guard netguard.Guard, req registrationRequest) error {
	if req.AccountID == "" || len(req.AccountID) > 128 ||
		req.Domain == "" || len(req.Domain) > 253 ||
		req.Username == "" || len(req.Username) > 128 ||
		len(req.AuthUsername) > 128 ||
		req.Password == "" || len(req.Password) > 256 ||
		len(req.TLSServerName) > 253 ||
		!strings.HasPrefix(req.RouteToken, "vpbx_rt_") || len(req.RouteToken) > 2048 ||
		req.WakeSecret == "" || len(req.WakeSecret) > 256 ||
		len(req.AlertRouteToken) > 2048 || len(req.AlertWakeSecret) > 256 {
		return errors.New("invalid registration payload")
	}
	switch req.Transport {
	case "udp", "tcp", "tls":
	default:
		return errors.New("transport must be udp, tcp, or tls")
	}
	if _, _, err := guard.Resolve(ctx, req.Address); err != nil {
		return err
	}
	return nil
}

func (m *Manager) create(w http.ResponseWriter, r *http.Request, clientIP string) {
	if m.opts.AppKey != "" {
		actual := sha256.Sum256([]byte(r.Header.Get("X-VoipPBX-App-Key")))
		expected := sha256.Sum256([]byte(m.opts.AppKey))
		if subtle.ConstantTimeCompare(actual[:], expected[:]) != 1 {
			fail(w, http.StatusUnauthorized, "invalid app key")
			return
		}
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req registrationRequest
	if !decode(body, &req) {
		fail(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validateReq(r.Context(), m.opts.Guard, req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if m.opts.Store.Count() >= m.opts.MaxRegistrations {
		fail(w, http.StatusServiceUnavailable, "proxy capacity reached")
		return
	}
	if m.opts.Store.CountByOwnerIP(clientIP) >= m.opts.MaxPerIP {
		fail(w, http.StatusTooManyRequests, "registration limit reached for this network")
		return
	}
	id := "vpbx_px_" + randomHex(16)
	manageSecret := randomHex(32)
	now := time.Now().Unix()
	reg := store.Registration{
		ID:               id,
		ManageSecretHash: store.HashSecret(manageSecret),
		OwnerIP:          clientIP,
		AccountID:        req.AccountID,
		Address:          req.Address,
		Domain:           req.Domain,
		Transport:        req.Transport,
		Username:         req.Username,
		AuthUsername:     req.AuthUsername,
		Password:         req.Password,
		TLSServerName:    req.TLSServerName,
		RouteToken:       req.RouteToken,
		WakeSecret:       req.WakeSecret,
		AlertRouteToken:  req.AlertRouteToken,
		AlertWakeSecret:  req.AlertWakeSecret,
		CreatedAt:        now,
		UpdatedAt:        now,
		ExpiresAt:        now + int64(m.opts.RegistrationTTL.Seconds()),
	}
	if err := m.startWatcher(reg); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := m.opts.Store.Put(reg); err != nil {
		m.stopWatcher(id)
		fail(w, http.StatusInternalServerError, "could not save registration")
		return
	}
	respond(w, http.StatusCreated, map[string]any{
		"registrationId": id,
		"manageSecret":   manageSecret,
		"status":         m.watcherStatus(id),
	})
}

func (m *Manager) authorizeRegistration(r *http.Request) (store.Registration, bool) {
	id := r.PathValue("id")
	secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || id == "" {
		return store.Registration{}, false
	}
	reg, exists := m.opts.Store.Get(id)
	if !exists || !reg.VerifyManageSecret(secret) {
		return store.Registration{}, false
	}
	return reg, true
}

func (m *Manager) status(w http.ResponseWriter, r *http.Request, _ string) {
	reg, ok := m.authorizeRegistration(r)
	if !ok {
		fail(w, http.StatusUnauthorized, "invalid registration credentials")
		return
	}
	now := time.Now().Unix()
	reg.ExpiresAt = now + int64(m.opts.RegistrationTTL.Seconds())
	_ = m.opts.Store.Put(reg)
	respond(w, http.StatusOK, map[string]any{
		"registrationId": reg.ID,
		"status":         m.watcherStatus(reg.ID),
		"updatedAt":      reg.UpdatedAt,
		"expiresAt":      reg.ExpiresAt,
	})
}

func (m *Manager) update(w http.ResponseWriter, r *http.Request, _ string) {
	reg, ok := m.authorizeRegistration(r)
	if !ok {
		fail(w, http.StatusUnauthorized, "invalid registration credentials")
		return
	}
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req registrationRequest
	if !decode(body, &req) {
		fail(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := validateReq(r.Context(), m.opts.Guard, req); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	reg.AccountID = req.AccountID
	reg.Address = req.Address
	reg.Domain = req.Domain
	reg.Transport = req.Transport
	reg.Username = req.Username
	reg.AuthUsername = req.AuthUsername
	reg.Password = req.Password
	reg.DigestRealm = ""
	reg.DigestAlgorithm = ""
	reg.DigestHA1 = ""
	reg.TLSServerName = req.TLSServerName
	reg.RouteToken = req.RouteToken
	reg.WakeSecret = req.WakeSecret
	reg.AlertRouteToken = req.AlertRouteToken
	reg.AlertWakeSecret = req.AlertWakeSecret
	now := time.Now().Unix()
	reg.UpdatedAt = now
	reg.ExpiresAt = now + int64(m.opts.RegistrationTTL.Seconds())

	if err := m.startWatcher(reg); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := m.opts.Store.Put(reg); err != nil {
		fail(w, http.StatusInternalServerError, "could not update registration")
		return
	}
	respond(w, http.StatusOK, map[string]any{
		"registrationId": reg.ID,
		"status":         m.watcherStatus(reg.ID),
		"updatedAt":      reg.UpdatedAt,
	})
}

func (m *Manager) remove(w http.ResponseWriter, r *http.Request, _ string) {
	reg, ok := m.authorizeRegistration(r)
	if !ok {
		fail(w, http.StatusUnauthorized, "invalid registration credentials")
		return
	}
	m.stopWatcher(reg.ID)
	if _, err := m.opts.Store.Delete(reg.ID); err != nil {
		fail(w, http.StatusInternalServerError, "could not delete registration")
		return
	}
	respond(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (m *Manager) limited(extra *ratelimit.Limiter, next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := m.clientIP(r)
		now := time.Now()
		if !m.ips.Allow(ip, now) || (extra != nil && !extra.Allow(ip, now)) {
			fail(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next(w, r, ip)
	}
}

func (m *Manager) clientIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip == "" {
		ip = r.RemoteAddr
	}
	if m.opts.TrustCloudflareIP && m.trustedProxy(ip) {
		if parsed, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("CF-Connecting-IP"))); err == nil {
			ip = parsed.Unmap().String()
			if m.opts.PublicEdge && parsed.Unmap().Is6() {
				ip = netip.PrefixFrom(parsed, 64).Masked().String()
			}
		}
	} else if m.opts.TrustForwardedIP && m.trustedProxy(ip) {
		if raw := strings.TrimSpace(r.Header.Get("X-Real-IP")); raw != "" {
			if parsed, err := netip.ParseAddr(raw); err == nil {
				ip = parsed.Unmap().String()
			}
		}
	}
	return ip
}

func (m *Manager) trustedProxy(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return true
	}
	for _, prefix := range m.opts.TrustedProxyCIDRs {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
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

func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, reason string) {
	respond(w, status, map[string]string{"error": reason})
}

package sipwatcher

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/voippbx/push-bridge/internal/relayclient"
)

type Sender interface {
	Send(context.Context, relayclient.Route, relayclient.Wake) error
}

type Config struct {
	AccountID       string            `json:"accountId"`
	Address         string            `json:"address"`
	Domain          string            `json:"domain"`
	Transport       string            `json:"transport"`
	Username        string            `json:"username"`
	AuthUsername    string            `json:"authUsername"`
	Password        string            `json:"password"`
	TLSServerName   string            `json:"tlsServerName"`
	ContactHost     string            `json:"contactHost"`
	Route           relayclient.Route `json:"-"`
	MaxAuthFailures int               `json:"-"`
	Hold            time.Duration     `json:"-"`
}

type Watcher struct {
	cfg      Config
	sender   Sender
	failures atomic.Int32
}

var sipPart = regexp.MustCompile(`^[a-zA-Z0-9._+%:\[\]-]+$`)

func New(config Config, sender Sender) (*Watcher, error) {
	if config.MaxAuthFailures <= 0 {
		config.MaxAuthFailures = 2
	}
	if config.Hold <= 0 {
		config.Hold = 15 * time.Second
	}
	if config.AuthUsername == "" {
		config.AuthUsername = config.Username
	}
	if _, _, err := net.SplitHostPort(config.Address); err != nil || !sipPart.MatchString(config.Username) || !sipPart.MatchString(config.Domain) || (config.ContactHost != "" && !sipPart.MatchString(config.ContactHost)) {
		return nil, errors.New("invalid SIP account address")
	}
	switch config.Transport {
	case "udp", "tcp", "tls":
	default:
		return nil, errors.New("invalid SIP transport")
	}
	return &Watcher{cfg: config, sender: sender}, nil
}

func (w *Watcher) Reset()     { w.failures.Store(0) }
func (w *Watcher) Open() bool { return w.failures.Load() >= int32(w.cfg.MaxAuthFailures) }

func (w *Watcher) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if !w.Open() {
			conn, err := w.dial(ctx)
			if err == nil {
				w.serve(ctx, conn)
			}
		}
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (w *Watcher) dial(ctx context.Context) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 25 * time.Second}
	if w.cfg.Transport == "tls" {
		host := w.cfg.TLSServerName
		if host == "" {
			host, _, _ = net.SplitHostPort(w.cfg.Address)
			if net.ParseIP(host) != nil {
				host = strings.Trim(w.cfg.Domain, "[]")
			}
		}
		tlsDialer := tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}}
		return tlsDialer.DialContext(ctx, "tcp", w.cfg.Address)
	}
	return dialer.DialContext(ctx, w.cfg.Transport, w.cfg.Address)
}

type call struct {
	invite message
	tag    string
	expiry time.Time
	wake   relayclient.Wake
}

type session struct {
	watcher                *Watcher
	conn                   net.Conn
	contact, regID, regTag string
	sequence               int
	auth                   string
	authenticated          bool
	staleRetried           bool
	awaiting               bool
	registerAt             time.Time
	pending                map[string]call
	ended                  map[string]call
}

func (w *Watcher) serve(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	host := conn.LocalAddr().String()
	if w.cfg.ContactHost != "" {
		host = w.cfg.ContactHost
		if _, _, err := net.SplitHostPort(host); err != nil {
			_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
			host = net.JoinHostPort(strings.Trim(host, "[]"), port)
		}
	}
	s := &session{watcher: w, conn: conn, contact: host, regID: randomID(), regTag: randomID(), pending: make(map[string]call), ended: make(map[string]call)}
	messages := make(chan message)
	go func() {
		defer close(messages)
		scanner := bufio.NewReaderSize(conn, maxMessage)
		packet := make([]byte, maxMessage)
		for {
			reader := scanner
			if w.cfg.Transport == "udp" {
				size, err := conn.Read(packet)
				if err != nil {
					return
				}
				reader = bufio.NewReaderSize(bytes.NewReader(packet[:size]), maxMessage)
			}
			m, err := parseMessage(reader)
			if err != nil {
				if w.cfg.Transport == "udp" {
					continue
				}
				return
			}
			if m.start == "" {
				continue
			}
			select {
			case messages <- m:
			case <-connCtx.Done():
				return
			}
		}
	}()
	if s.register() != nil {
		return
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case m, ok := <-messages:
			if !ok {
				return
			}
			if m.status() != 0 {
				if !s.registration(m) {
					return
				}
			} else {
				s.incoming(ctx, m)
			}
		case now := <-ticker.C:
			for id, c := range s.pending {
				if !now.Before(c.expiry) {
					_ = s.write(response(c.invite, 480, "Temporarily Unavailable", c.tag))
					s.finish(id, c)
				}
			}
			for id, c := range s.ended {
				if !now.Before(c.expiry) {
					delete(s.ended, id)
				}
			}
			if !w.Open() && !now.Before(s.registerAt) {
				if s.awaiting && s.authenticated {
					// A lost authenticated transaction is ambiguous. Stop until reset.
					w.failures.Store(int32(w.cfg.MaxAuthFailures))
					continue
				}
				if s.register() != nil {
					return
				}
			} else if w.Open() && len(s.pending) == 0 {
				return
			}
		}
	}
}

func (s *session) write(data []byte) error {
	_ = s.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err := s.conn.Write(data)
	return err
}

func (s *session) register() error {
	if s.watcher.Open() {
		return errors.New("SIP auth circuit open")
	}
	s.sequence++
	s.awaiting = true
	s.registerAt = time.Now().Add(8 * time.Second)
	cfg := s.watcher.cfg
	target := "sip:" + cfg.Domain
	aor := "sip:" + cfg.Username + "@" + cfg.Domain
	return s.write([]byte(fmt.Sprintf("REGISTER %s SIP/2.0\r\nVia: SIP/2.0/%s %s;branch=z9hG4bK%s;rport\r\nMax-Forwards: 70\r\nFrom: <%s>;tag=%s\r\nTo: <%s>\r\nCall-ID: %s\r\nCSeq: %d REGISTER\r\nContact: <sip:%s@%s;transport=%s>\r\nExpires: 120\r\n%sContent-Length: 0\r\n\r\n", target, strings.ToUpper(cfg.Transport), s.contact, randomID(), aor, s.regTag, aor, s.regID, s.sequence, cfg.Username, s.contact, cfg.Transport, s.auth)))
}

func (s *session) registration(m message) bool {
	if !s.awaiting || m.headers.Get("Call-ID") != s.regID || m.headers.Get("CSeq") != strconv.Itoa(s.sequence)+" REGISTER" {
		return true
	}
	status := m.status()
	if status < 200 {
		return true
	}
	s.awaiting = false
	cfg := s.watcher.cfg
	switch status {
	case 200:
		s.watcher.Reset()
		s.staleRetried = false
		s.authenticated = false
		s.auth = ""
		s.registerAt = time.Now().Add(60 * time.Second)
	case 401, 407:
		challenge, header := "WWW-Authenticate", "Authorization"
		if status == 407 {
			challenge, header = "Proxy-Authenticate", "Proxy-Authorization"
		}
		challengeValue := m.headers.Get(challenge)
		stale := strings.EqualFold(digestFields(challengeValue)["stale"], "true")
		if s.authenticated && (!stale || s.staleRetried) {
			s.staleRetried = false
			if s.watcher.failures.Add(1) >= int32(cfg.MaxAuthFailures) {
				return true
			}
			s.registerAt = time.Now().Add(5 * time.Second)
			s.authenticated = false
			s.auth = ""
			return true
		}
		s.staleRetried = s.authenticated && stale
		value, err := digest(challengeValue, cfg.AuthUsername, cfg.Password, "sip:"+cfg.Domain)
		if err != nil {
			s.watcher.failures.Store(int32(cfg.MaxAuthFailures))
			return true
		}
		s.auth = header + ": " + value + "\r\n"
		s.authenticated = true
		return s.register() == nil
	case 403:
		s.watcher.failures.Add(1)
		s.authenticated = false
		s.auth = ""
		s.registerAt = time.Now().Add(5 * time.Second)
	default:
		s.authenticated = false
		s.auth = ""
		s.registerAt = time.Now().Add(30 * time.Second)
	}
	return true
}

func (s *session) incoming(ctx context.Context, m message) {
	id := m.headers.Get("Call-ID")
	if id == "" || len(id) > 256 {
		return
	}
	switch m.method() {
	case "OPTIONS":
		_ = s.write(response(m, 200, "OK", randomID()))
	case "INVITE":
		if prior, ok := s.ended[id]; ok {
			_ = s.write(response(m, priorStatus(prior), priorReason(prior), prior.tag))
			return
		}
		if prior, ok := s.pending[id]; ok {
			_ = s.write(response(m, 180, "Ringing", prior.tag))
			return
		}
		if len(s.pending)+len(s.ended) >= 256 {
			_ = s.write(response(m, 503, "Service Unavailable", randomID()))
			return
		}
		w := s.watcher
		display, uri, _ := strings.Cut(m.headers.Get("From"), "<")
		if uri == "" {
			uri, display = display, ""
		}
		uri = strings.TrimSpace(uri)
		if scheme, address, ok := strings.Cut(uri, ":"); ok &&
			(strings.EqualFold(scheme, "sip") || strings.EqualFold(scheme, "sips")) {
			uri = address
		}
		number, _, _ := strings.Cut(uri, "@")
		c := call{invite: m, tag: randomID(), expiry: time.Now().Add(w.cfg.Hold), wake: relayclient.Wake{Event: "incoming_call", CallID: id, AccountID: w.cfg.AccountID, CallerNumber: callerField(number), CallerName: callerField(strings.Trim(strings.TrimSpace(display), "\""))}}
		s.pending[id] = c
		_ = s.write(response(m, 100, "Trying", c.tag))
		_ = s.write(response(m, 180, "Ringing", c.tag))
		s.sendWake(ctx, c.wake)
	case "CANCEL", "BYE":
		c, ok := s.pending[id]
		if !ok {
			if prior, ended := s.ended[id]; m.method() == "CANCEL" && ended && prior.wake.Event == "cancel_call" {
				_ = s.write(response(m, 200, "OK", prior.tag))
			} else {
				_ = s.write(response(m, 481, "Call/Transaction Does Not Exist", randomID()))
			}
			return
		}
		_ = s.write(response(m, 200, "OK", c.tag))
		_ = s.write(response(c.invite, 487, "Request Terminated", c.tag))
		c.wake.Event = "cancel_call"
		s.finish(id, c)
		s.sendWake(ctx, c.wake)
	}
}

func callerField(value string) string {
	value = strings.ToValidUTF8(value, "")
	if len(value) <= 256 {
		return value
	}
	end := 256
	for !utf8.RuneStart(value[end]) {
		end--
	}
	return value[:end]
}

func (s *session) finish(id string, c call) {
	delete(s.pending, id)
	c.expiry = time.Now().Add(32 * time.Second)
	s.ended[id] = c
}

func priorStatus(c call) int {
	if c.wake.Event == "cancel_call" {
		return 487
	}
	return 480
}
func priorReason(c call) string {
	if c.wake.Event == "cancel_call" {
		return "Request Terminated"
	}
	return "Temporarily Unavailable"
}

func (s *session) sendWake(ctx context.Context, wake relayclient.Wake) {
	go func() {
		deadline, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		_ = s.watcher.sender.Send(deadline, s.watcher.cfg.Route, wake)
	}()
}

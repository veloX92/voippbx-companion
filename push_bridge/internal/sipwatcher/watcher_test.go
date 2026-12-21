package sipwatcher

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/voippbx/push-bridge/internal/relayclient"
)

type recordingConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *recordingConn) Write(data []byte) (int, error) { return c.buf.Write(data) }
func (*recordingConn) SetWriteDeadline(time.Time) error { return nil }

type captureWake chan relayclient.Wake

func (c captureWake) Send(_ context.Context, _ relayclient.Route, wake relayclient.Wake) error {
	c <- wake
	return nil
}

func testSession(t *testing.T, sender Sender) (*Watcher, *session, *recordingConn) {
	t.Helper()
	w, err := New(Config{Address: "127.0.0.1:5060", Domain: "pbx.example", Username: "101",
		Password: "test", Transport: "udp", AccountID: "desk"}, sender)
	if err != nil {
		t.Fatal(err)
	}
	wire := new(recordingConn)
	return w, &session{watcher: w, conn: wire, regID: "registration", regTag: "tag", contact: "127.0.0.1:5070",
		pending: make(map[string]call), ended: make(map[string]call)}, wire
}

func parse(t *testing.T, input string) message {
	t.Helper()
	m, err := parseMessage(bufio.NewReader(strings.NewReader(input)))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRegisterDigestAndTwoStrikeReset(t *testing.T) {
	w, s, wire := testSession(t, nil)
	for _, alg := range []string{"MD5", "SHA-256"} {
		if err := s.register(); err != nil {
			t.Fatal(err)
		}
		challenge := fmt.Sprintf("WWW-Authenticate: Digest realm=\"pbx\", nonce=\"nonce\", algorithm=%s, qop=\"auth,auth-int\"\r\n", alg)
		reply := func(code int, headers string) message {
			return parse(t, fmt.Sprintf("SIP/2.0 %d Test\r\nCall-ID: registration\r\nCSeq: %d REGISTER\r\n%sContent-Length: 0\r\n\r\n", code, s.sequence, headers))
		}
		if !s.registration(reply(401, challenge)) || !strings.Contains(wire.buf.String(), "algorithm="+alg+", qop=auth") {
			t.Fatalf("no Digest REGISTER with %s", alg)
		}
		if w.Open() {
			t.Fatal("initial challenge counted as failed authentication")
		}
		s.registration(reply(401, challenge))
	}
	if !w.Open() || s.register() == nil {
		t.Fatal("circuit should block further REGISTERs")
	}
	w.Reset()
	if w.Open() || s.register() != nil {
		t.Fatal("circuit should permit REGISTER after reset")
	}
}

func TestStaleDigestNonceRetriesOnceWithoutStrike(t *testing.T) {
	w, s, wire := testSession(t, nil)
	if err := s.register(); err != nil {
		t.Fatal(err)
	}
	challenge := func(nonce, stale string) message {
		return parse(t, fmt.Sprintf("SIP/2.0 401 Unauthorized\r\nCall-ID: registration\r\nCSeq: %d REGISTER\r\nWWW-Authenticate: Digest realm=\"pbx\", nonce=\"%s\", stale=%s\r\nContent-Length: 0\r\n\r\n", s.sequence, nonce, stale))
	}
	s.registration(challenge("first", "false"))
	s.registration(challenge("second", "true"))
	if w.failures.Load() != 0 || !strings.Contains(wire.buf.String(), `nonce="second"`) {
		t.Fatal("stale nonce should trigger an authenticated retry without a strike")
	}
	s.registration(challenge("third", "true"))
	if w.failures.Load() != 1 || strings.Contains(wire.buf.String(), `nonce="third"`) {
		t.Fatal("repeated stale challenges should count as a failure")
	}
}

func TestAuthCircuitBreakerStopsAfterTwoForbiddenResponses(t *testing.T) {
	w, s, wire := testSession(t, nil)
	if err := s.register(); err != nil {
		t.Fatal(err)
	}
	reply := func() message {
		return parse(t, fmt.Sprintf("SIP/2.0 403 Forbidden\r\nCall-ID: registration\r\nCSeq: %d REGISTER\r\nContent-Length: 0\r\n\r\n", s.sequence))
	}
	s.registration(reply())
	if w.Open() {
		t.Fatal("one forbidden response should not open the circuit")
	}
	if err := s.register(); err != nil {
		t.Fatal(err)
	}
	s.registration(reply())
	if !w.Open() {
		t.Fatal("two consecutive forbidden responses should open the circuit")
	}
	wire.buf.Reset()
	if err := s.register(); err == nil {
		t.Fatal("open circuit allowed another REGISTER")
	}
	if wire.buf.Len() != 0 {
		t.Fatal("open circuit wrote a REGISTER")
	}
}

func TestInviteRetransmitAndCancel(t *testing.T) {
	wakes := make(captureWake, 3)
	_, s, wire := testSession(t, wakes)
	request := func(method string) message {
		return parse(t, method+" sip:101@pbx.example SIP/2.0\r\nv: SIP/2.0/UDP pbx.example;branch=z9hG4bK1\r\nf: \"Desk\" <sip:202@pbx.example>;tag=from\r\nt: <sip:101@pbx.example>\r\ni: call-one\r\nCSeq: 1 "+method+"\r\nl: 0\r\n\r\n")
	}
	expectWake := func(event string) {
		t.Helper()
		select {
		case wake := <-wakes:
			if wake.Event != event || wake.CallID != "call-one" || wake.AccountID != "desk" || wake.CallerNumber != "202" {
				t.Fatalf("unexpected wake: %+v", wake)
			}
		case <-time.After(time.Second):
			t.Fatalf("no %s wake", event)
		}
	}
	invite := request("INVITE")
	s.incoming(t.Context(), invite)
	expectWake("incoming_call")
	response := wire.buf.String()
	if !strings.HasPrefix(response, "SIP/2.0 100 Trying") ||
		!strings.Contains(response, "SIP/2.0 180 Ringing") || !strings.Contains(response, "Call-Id: call-one") && !strings.Contains(response, "Call-ID: call-one") {
		t.Fatal("missing provisional replies")
	}
	s.incoming(t.Context(), invite)
	wire.buf.Reset()
	s.incoming(t.Context(), request("CANCEL"))
	expectWake("cancel_call")
	if !strings.HasPrefix(wire.buf.String(), "SIP/2.0 200 OK") || !strings.Contains(wire.buf.String(), "SIP/2.0 487 Request Terminated") {
		t.Fatal("missing CANCEL or INVITE final response")
	}
	if len(s.pending) != 0 || len(s.ended) != 1 {
		t.Fatal("cancelled call retained as pending")
	}
}

func TestStreamKeepAliveDoesNotConsumeSIPStartLine(t *testing.T) {
	reader := bufio.NewReader(strings.NewReader("\r\nOPTIONS sip:101@pbx.example SIP/2.0\r\nContent-Length: 0\r\n\r\n"))
	pong, err := parseMessage(reader)
	if err != nil || pong.start != "" {
		t.Fatalf("unexpected keep-alive parse: %v, %v", pong, err)
	}
	options, err := parseMessage(reader)
	if err != nil || options.method() != "OPTIONS" {
		t.Fatalf("OPTIONS lost after keep-alive: %v, %v", options, err)
	}
}

func TestCallerFieldTruncatesAtUTF8Boundary(t *testing.T) {
	value := callerField(strings.Repeat("x", 255) + "☎desk")
	if len(value) != 255 || !utf8.ValidString(value) {
		t.Fatal("invalid caller field length or encoding")
	}
}

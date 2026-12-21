package sipwatcher

import (
	"bufio"
	"strings"
	"testing"
)

func TestParseMessageAliasesBodyAndResponse(t *testing.T) {
	input := "INVITE sip:101@pbx.example SIP/2.0\r\n" +
		"v: SIP/2.0/UDP host;branch=z9hG4bK\r\n" +
		"f: <sip:202@pbx.example>;tag=from\r\n" +
		"t: <sip:101@pbx.example>\r\n" +
		"i: call-1\r\n" +
		"CSeq: 7 INVITE\r\n" +
		"l: 4\r\n\r\nbody"
	m, err := parseMessage(bufio.NewReader(strings.NewReader(input)))
	if err != nil {
		t.Fatal(err)
	}
	if m.method() != "INVITE" || m.status() != 0 || m.headers.Get("Via") == "" || m.headers.Get("Call-ID") != "call-1" {
		t.Fatalf("unexpected parsed message: %+v", m)
	}
	if got := string(response(m, 180, "Ringing", "to-tag")); !strings.Contains(got, "SIP/2.0 180 Ringing") || !strings.Contains(got, "To: <sip:101@pbx.example>;tag=to-tag") || !strings.HasSuffix(got, "Content-Length: 0\r\n\r\n") {
		t.Fatalf("unexpected SIP response: %q", got)
	}
}

func TestDigestSupportsMD5AndSHA256(t *testing.T) {
	for _, algorithm := range []string{"MD5", "SHA-256"} {
		t.Run(algorithm, func(t *testing.T) {
			header, err := digest(
				`Digest realm="pbx", nonce="nonce", algorithm=`+algorithm+`, qop="auth,auth-int", opaque="opaque"`,
				"101",
				"secret",
				"sip:pbx.example",
			)
			if err != nil {
				t.Fatal(err)
			}
			fields := digestFields(header)
			if fields["username"] != "101" || fields["realm"] != "pbx" || fields["nonce"] != "nonce" || fields["qop"] != "auth" || fields["nc"] != "00000001" || fields["opaque"] != "opaque" {
				t.Fatalf("unexpected digest fields: %#v", fields)
			}
			wantResponseLength := 32
			if algorithm == "SHA-256" {
				wantResponseLength = 64
			}
			if len(fields["cnonce"]) != 32 || len(fields["response"]) != wantResponseLength {
				t.Fatalf("unexpected digest lengths: %#v", fields)
			}
		})
	}
}

package sipwatcher

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

func randomID() string {
	var bytes [16]byte
	_, _ = rand.Read(bytes[:])
	return hex.EncodeToString(bytes[:])
}

func digestFields(value string) map[string]string {
	result := make(map[string]string)
	scheme, value, _ := strings.Cut(value, " ")
	if !strings.EqualFold(scheme, "Digest") {
		return result
	}
	for strings.TrimSpace(value) != "" {
		value = strings.TrimLeft(value, " ,\t")
		key, tail, ok := strings.Cut(value, "=")
		if !ok {
			break
		}
		tail = strings.TrimSpace(tail)
		var field string
		if strings.HasPrefix(tail, "\"") {
			var b strings.Builder
			closed := false
			for i := 1; i < len(tail); i++ {
				if tail[i] == '"' {
					value = tail[i+1:]
					closed = true
					break
				}
				if tail[i] == '\\' && i+1 < len(tail) {
					i++
				}
				b.WriteByte(tail[i])
			}
			if !closed {
				return nil
			}
			field = b.String()
		} else {
			field, value, _ = strings.Cut(tail, ",")
		}
		result[strings.ToLower(strings.TrimSpace(key))] = strings.TrimSpace(field)
	}
	return result
}

func digest(challenge, user, password, uri string) (string, error) {
	fields := digestFields(challenge)
	realm, nonce, algorithm, qop := fields["realm"], fields["nonce"], strings.ToUpper(fields["algorithm"]), fields["qop"]
	if nonce == "" || realm == "" {
		return "", errors.New("invalid Digest challenge")
	}
	hash := func(input string) string { sum := md5.Sum([]byte(input)); return hex.EncodeToString(sum[:]) }
	switch algorithm {
	case "", "MD5":
		algorithm = "MD5"
	case "SHA-256":
		hash = func(input string) string { sum := sha256.Sum256([]byte(input)); return hex.EncodeToString(sum[:]) }
	default:
		return "", errors.New("unsupported Digest algorithm")
	}
	if qop != "" {
		auth := false
		for _, mode := range strings.Split(qop, ",") {
			if strings.TrimSpace(mode) == "auth" {
				auth = true
			}
		}
		if !auth {
			return "", errors.New("unsupported Digest qop")
		}
	}
	ha1, ha2 := hash(user+":"+realm+":"+password), hash("REGISTER:"+uri)
	suffix := ""
	input := ha1 + ":" + nonce + ":"
	if qop != "" {
		cnonce := randomID()
		input += "00000001:" + cnonce + ":auth:"
		suffix = fmt.Sprintf(", qop=auth, nc=00000001, cnonce=%q", cnonce)
	}
	if opaque := fields["opaque"]; opaque != "" {
		suffix += fmt.Sprintf(", opaque=%q", opaque)
	}
	return fmt.Sprintf("Digest username=%q, realm=%q, nonce=%q, uri=%q, response=%q, algorithm=%s%s", user, realm, nonce, uri, hash(input+ha2), algorithm, suffix), nil
}

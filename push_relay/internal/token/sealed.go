package token

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const Prefix = "vpbx_rt_"

type Device struct {
	Platform    string `json:"platform"`
	DeviceToken string `json:"deviceToken"`
	BundleID    string `json:"bundleId"`
	Sandbox     bool   `json:"sandbox"`
}

type Claims struct {
	Device
	SecretHash [sha256.Size]byte `json:"secretHash"`
	WakeSecret string            `json:"wakeSecret"`
	IssuedAt   int64             `json:"issuedAt"`
}

type Enrollment struct {
	RouteToken string `json:"routeToken"`
	WakeSecret string `json:"wakeSecret"`
	IssuedAt   int64  `json:"issuedAt"`
}

type Sealer struct {
	current  cipher.AEAD
	previous cipher.AEAD
}

func New(current, previous string) (*Sealer, error) {
	active, err := decodeKey(current)
	if err != nil {
		return nil, err
	}
	s := &Sealer{current: active}
	if previous != "" {
		s.previous, err = decodeKey(previous)
	}
	return s, err
}

func decodeKey(input string) (cipher.AEAD, error) {
	for _, decode := range []func(string) ([]byte, error){hex.DecodeString, base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString, base64.URLEncoding.DecodeString, base64.RawURLEncoding.DecodeString} {
		key, err := decode(input)
		if err == nil && len(key) == 32 {
			block, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}
			return cipher.NewGCM(block)
		}
	}
	return nil, errors.New("relay token key must encode 32 bytes")
}

func (s *Sealer) Enroll(device Device, now time.Time) (Enrollment, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return Enrollment{}, err
	}
	secret := base64.RawURLEncoding.EncodeToString(raw[:])
	claims := Claims{Device: device, SecretHash: sha256.Sum256([]byte(secret)), WakeSecret: secret, IssuedAt: now.Unix()}
	plaintext, err := json.Marshal(claims)
	if err != nil {
		return Enrollment{}, err
	}
	nonce := make([]byte, s.current.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Enrollment{}, err
	}
	sealed := s.current.Seal(nonce, nonce, plaintext, []byte(Prefix))
	return Enrollment{Prefix + base64.RawURLEncoding.EncodeToString(sealed), secret, claims.IssuedAt}, nil
}

func (s *Sealer) Open(route string) (Claims, error) {
	encrypted, ok := strings.CutPrefix(route, Prefix)
	if !ok {
		return Claims{}, errors.New("invalid route token")
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(encrypted)
	if err == nil && base64.RawURLEncoding.EncodeToString(data) == encrypted && len(data) >= s.current.NonceSize()+s.current.Overhead() {
		for _, aead := range []cipher.AEAD{s.current, s.previous} {
			if aead == nil {
				continue
			}
			n := aead.NonceSize()
			plaintext, err := aead.Open(nil, data[:n], data[n:], []byte(Prefix))
			if err == nil {
				var claims Claims
				if err := json.Unmarshal(plaintext, &claims); err == nil {
					return claims, nil
				}
			}
		}
	}
	return Claims{}, errors.New("invalid route token")
}

func (c Claims) Verify(secret string) bool {
	hash := sha256.Sum256([]byte(secret))
	return subtle.ConstantTimeCompare(hash[:], c.SecretHash[:]) == 1
}

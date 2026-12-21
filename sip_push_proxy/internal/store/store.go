package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

type Registration struct {
	ID               string `json:"id"`
	ManageSecretHash string `json:"manageSecretHash"`
	OwnerIP          string `json:"ownerIp,omitempty"`
	AccountID        string `json:"accountId"`
	Address          string `json:"address"`
	Domain           string `json:"domain"`
	Transport        string `json:"transport"`
	Username         string `json:"username"`
	AuthUsername     string `json:"authUsername"`
	Password         string `json:"password,omitempty"`
	DigestRealm      string `json:"digestRealm,omitempty"`
	DigestAlgorithm  string `json:"digestAlgorithm,omitempty"`
	DigestHA1        string `json:"digestHa1,omitempty"`
	TLSServerName    string `json:"tlsServerName,omitempty"`
	RouteToken       string `json:"routeToken"`
	WakeSecret       string `json:"wakeSecret"`
	AlertRouteToken  string `json:"alertRouteToken,omitempty"`
	AlertWakeSecret  string `json:"alertWakeSecret,omitempty"`
	CreatedAt        int64  `json:"createdAt"`
	UpdatedAt        int64  `json:"updatedAt"`
	ExpiresAt        int64  `json:"expiresAt"`
}

func HashSecret(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(sum[:])
}

func (r Registration) VerifyManageSecret(secret string) bool {
	if secret == "" || r.ManageSecretHash == "" {
		return false
	}
	actual := HashSecret(secret)
	return subtle.ConstantTimeCompare([]byte(actual), []byte(r.ManageSecretHash)) == 1
}

type Store struct {
	mu       sync.Mutex
	path     string
	current  cipher.AEAD
	previous cipher.AEAD
	items    map[string]Registration
}

func makeAEAD(hexKey string) (cipher.AEAD, error) {
	raw, err := hex.DecodeString(hexKey)
	if err != nil || len(raw) != 32 {
		return nil, errors.New("PROXY_STORE_KEY must be 64 hex characters")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func Open(path, keyHex, prevKeyHex string) (*Store, error) {
	current, err := makeAEAD(keyHex)
	if err != nil {
		return nil, err
	}
	var previous cipher.AEAD
	if prevKeyHex != "" {
		previous, err = makeAEAD(prevKeyHex)
		if err != nil {
			return nil, errors.New("PROXY_PREVIOUS_STORE_KEY must be 64 hex characters")
		}
	}
	s := &Store{
		path:     path,
		current:  current,
		previous: previous,
		items:    make(map[string]Registration),
	}
	if path != "" {
		if err := s.load(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Store) load() error {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	plain, err := s.decrypt(data)
	if err != nil {
		return errors.New("could not decrypt registration store")
	}
	var loaded map[string]Registration
	if err := json.Unmarshal(plain, &loaded); err != nil {
		return errors.New("corrupted registration store")
	}
	if loaded != nil {
		s.items = loaded
	}
	return nil
}

func (s *Store) decrypt(blob []byte) ([]byte, error) {
	tryOpen := func(aead cipher.AEAD) ([]byte, error) {
		if aead == nil || len(blob) < aead.NonceSize() {
			return nil, errors.New("invalid ciphertext")
		}
		return aead.Open(nil, blob[:aead.NonceSize()], blob[aead.NonceSize():], nil)
	}
	if plain, err := tryOpen(s.current); err == nil {
		return plain, nil
	}
	return tryOpen(s.previous)
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	plain, err := json.Marshal(s.items)
	if err != nil {
		return err
	}
	nonce := make([]byte, s.current.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	sealed := s.current.Seal(nonce, nonce, plain, nil)
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, sealed, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func (s *Store) List() []Registration {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Registration, 0, len(s.items))
	for _, r := range s.items {
		out = append(out, r)
	}
	return out
}

func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

func (s *Store) CountByOwnerIP(ip string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, r := range s.items {
		if r.OwnerIP == ip {
			n++
		}
	}
	return n
}

func (s *Store) Get(id string) (Registration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.items[id]
	return r, ok
}

func (s *Store) Put(r Registration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items[r.ID] = r
	return s.saveLocked()
}

func (s *Store) Delete(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.items[id]; !ok {
		return false, nil
	}
	delete(s.items, id)
	return true, s.saveLocked()
}

// ScrubPassword replaces the plaintext SIP password with its realm-scoped HA1 digest.
func (s *Store) ScrubPassword(id, realm, algorithm, ha1 string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.items[id]
	if !ok {
		return nil
	}
	r.Password = ""
	r.DigestRealm = realm
	r.DigestAlgorithm = algorithm
	r.DigestHA1 = ha1
	s.items[id] = r
	return s.saveLocked()
}

// PurgeExpired removes all registrations whose ExpiresAt timestamp has passed
// and returns the deleted registration IDs.
func (s *Store) PurgeExpired(nowUnix int64) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var expired []string
	for id, r := range s.items {
		if r.ExpiresAt > 0 && nowUnix >= r.ExpiresAt {
			expired = append(expired, id)
			delete(s.items, id)
		}
	}
	if len(expired) == 0 {
		return nil, nil
	}
	return expired, s.saveLocked()
}

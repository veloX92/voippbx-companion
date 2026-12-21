package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEncryptedPersistenceAndKeyRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "regs.enc")
	key1 := strings.Repeat("11", 32)
	key2 := strings.Repeat("22", 32)

	s1, err := Open(path, key1, "")
	if err != nil {
		t.Fatal(err)
	}
	reg := Registration{
		ID:               "vpbx_px_abc",
		ManageSecretHash: HashSecret("super-manage-secret"),
		AccountID:        "acc1",
		Address:          "1.1.1.1:5061",
		Domain:           "pbx.example.com",
		Transport:        "tls",
		Username:         "1001",
		Password:         "ultra-secret-sip-pass",
		RouteToken:       "vpbx_rt_token",
		WakeSecret:       "wake-secret",
	}
	if err := s1.Put(reg); err != nil {
		t.Fatal(err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("ultra-secret-sip-pass")) || bytes.Contains(raw, []byte("wake-secret")) {
		t.Fatal("store file must not contain plaintext secrets")
	}

	// Rotate to key2 with key1 as previous.
	s2, err := Open(path, key2, key1)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s2.Get("vpbx_px_abc")
	if !ok || got.Password != "ultra-secret-sip-pass" || !got.VerifyManageSecret("super-manage-secret") {
		t.Fatalf("unexpected reloaded registration: %+v", got)
	}

	if deleted, err := s2.Delete("vpbx_px_abc"); err != nil || !deleted {
		t.Fatalf("delete failed: deleted=%v err=%v", deleted, err)
	}
	if s2.Count() != 0 {
		t.Fatal("expected empty store after delete")
	}

	// Verify password scrubbing and TTL expiry.
	reg.ExpiresAt = 100
	if err := s2.Put(reg); err != nil {
		t.Fatal(err)
	}
	if err := s2.ScrubPassword(reg.ID, "pbx.example.com", "MD5", "deadbeef"); err != nil {
		t.Fatal(err)
	}
	scrubbed, ok := s2.Get(reg.ID)
	if !ok || scrubbed.Password != "" || scrubbed.DigestHA1 != "deadbeef" {
		t.Fatalf("expected password scrubbed to HA1, got %+v", scrubbed)
	}
	expired, err := s2.PurgeExpired(101)
	if err != nil || len(expired) != 1 || expired[0] != reg.ID || s2.Count() != 0 {
		t.Fatalf("expected registration to expire, got expired=%v count=%d err=%v", expired, s2.Count(), err)
	}
}

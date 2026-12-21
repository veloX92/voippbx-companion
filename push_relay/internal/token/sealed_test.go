package token

import (
	"encoding/hex"
	"testing"
	"time"
)

func TestSealTamperRotationAndConstantTimeVerify(t *testing.T) {
	current := hex.EncodeToString(make([]byte, 32))
	previousBytes := make([]byte, 32)
	previousBytes[0] = 1
	previous := hex.EncodeToString(previousBytes)
	old, err := New(previous, "")
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := old.Enroll(Device{Platform: "fcm", DeviceToken: "token", BundleID: "com.example.app"}, time.Unix(100, 0))
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := New(current, previous)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := rotated.Open(enrolled.RouteToken)
	if err != nil || !claims.Verify(enrolled.WakeSecret) {
		t.Fatalf("rotation open failed: %v", err)
	}
	tampered := enrolled.RouteToken[:len(enrolled.RouteToken)-1] + "x"
	if _, err := rotated.Open(tampered); err == nil {
		t.Fatal("tampered token accepted")
	}
	if claims.Verify("wrong") {
		t.Fatal("wrong secret accepted")
	}
}

package ratelimit

import (
	"testing"
	"time"
)

func TestBurstRefillCapacityAndSweep(t *testing.T) {
	now := time.Unix(100, 0)
	l := New(2, 2, 1, time.Minute)
	if !l.Allow("one", now) || !l.Allow("one", now) || l.Allow("one", now) {
		t.Fatal("incorrect burst")
	}
	if !l.Allow("two", now) || l.Allow("three", now) {
		t.Fatal("incorrect capacity")
	}
	if l.Allow("one", now.Add(500*time.Millisecond)) || !l.Allow("one", now.Add(time.Second)) {
		t.Fatal("incorrect refill")
	}
	if !l.Allow("three", now.Add(time.Minute)) {
		t.Fatal("idle bucket not swept")
	}
}

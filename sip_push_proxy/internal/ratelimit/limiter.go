package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	at     time.Time
}

type Limiter struct {
	mu        sync.Mutex
	entries   map[string]bucket
	maximum   int
	burst     float64
	perSecond float64
	idle      time.Duration
	nextSweep time.Time
}

func New(maximum int, burst, perSecond float64, idle time.Duration) *Limiter {
	return &Limiter{entries: make(map[string]bucket), maximum: maximum, burst: burst, perSecond: perSecond, idle: idle}
}

func (l *Limiter) Allow(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.nextSweep) {
		for key, entry := range l.entries {
			if now.Sub(entry.at) >= l.idle {
				delete(l.entries, key)
			}
		}
		l.nextSweep = now.Add(time.Minute)
	}
	entry, exists := l.entries[key]
	if !exists {
		if len(l.entries) >= l.maximum {
			return false
		}
		entry = bucket{tokens: l.burst, at: now}
	}
	entry.tokens = min(l.burst, entry.tokens+max(0, now.Sub(entry.at).Seconds())*l.perSecond)
	entry.at = now
	allowed := entry.tokens >= 1
	if allowed {
		entry.tokens--
	}
	l.entries[key] = entry
	return allowed
}

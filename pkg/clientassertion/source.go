package clientassertion

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	// maxCacheTime bounds how long an assertion is reused, whatever its
	// claims say: kube-apiserver can extend a token's expiry to a year while
	// the kubelet still replaces the file far sooner.
	maxCacheTime = 10 * time.Minute
	// unknownLifetimeCacheTime is how long an assertion without a readable
	// exp claim is reused.
	unknownLifetimeCacheTime = time.Minute
	// minRereadInterval is the least time between two reads of the file, so
	// that a file the platform has not replaced yet is not read for every
	// request.
	minRereadInterval = 10 * time.Second
	// rotationFraction is the share of its lifetime after which an assertion
	// is read again: the kubelet replaces a projected service account token
	// once it reaches 80% of its lifetime.
	rotationFraction = 0.8
)

// source reads the assertion file and caches its content. It reads the file
// again once the assertion reaches rotationFraction of its lifetime, after
// maxCacheTime, or after invalidate, whichever comes first, and never more
// often than minRereadInterval.
type source struct {
	path string
	now  func() time.Time

	mu        sync.Mutex
	assertion string
	readAt    time.Time
	refreshAt time.Time
	expiry    time.Time // zero when unknown
}

func newSource(path string) *source {
	return &source{path: path, now: time.Now}
}

// Assertion returns the cached assertion, reading the file when it is due.
func (s *source) Assertion() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	if s.assertion != "" && now.Before(s.refreshAt) {
		return s.checkExpiry(now)
	}
	if s.assertion != "" && now.Sub(s.readAt) < minRereadInterval {
		return s.checkExpiry(now)
	}

	assertion, err := ReadFile(s.path)
	if err != nil {
		return "", err
	}
	s.assertion = assertion
	s.readAt = now
	s.expiry, s.refreshAt = schedule(assertion, now)
	return s.checkExpiry(now)
}

// checkExpiry returns the cached assertion unless it has expired: the token
// endpoint would only refuse it, so say why instead.
func (s *source) checkExpiry(now time.Time) (string, error) {
	if !s.expiry.IsZero() && !now.Before(s.expiry) {
		return "", fmt.Errorf("client assertion in %s expired at %s", s.path, s.expiry.UTC().Format(time.RFC3339))
	}
	return s.assertion, nil
}

// invalidate makes the next call read the file again, subject to
// minRereadInterval: the token endpoint refused the assertion, so it may have
// been replaced early.
func (s *source) invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refreshAt = time.Time{}
}

// schedule returns when assertion expires, zero when unknown, and when to read
// the file again.
func schedule(assertion string, now time.Time) (expiry, refreshAt time.Time) {
	refreshAt = now.Add(maxCacheTime)
	exp, iat, ok := lifetime(assertion)
	if !ok {
		return time.Time{}, now.Add(unknownLifetimeCacheTime)
	}
	if iat.IsZero() || iat.After(now) {
		iat = now
	}
	if exp.After(iat) {
		rotation := iat.Add(time.Duration(float64(exp.Sub(iat)) * rotationFraction))
		if rotation.Before(refreshAt) {
			refreshAt = rotation
		}
	}
	return exp, refreshAt
}

// lifetime reads the exp and iat claims of a JWT without verifying it: the
// values only decide when to read the file again. ok is false when the
// assertion is not a JWT with an exp claim; iat is zero when absent.
func lifetime(assertion string) (exp, iat time.Time, ok bool) {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return time.Time{}, time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, time.Time{}, false
	}
	var claims struct {
		Exp *json.Number `json:"exp"`
		Iat *json.Number `json:"iat"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == nil {
		return time.Time{}, time.Time{}, false
	}
	exp, ok = numericDate(*claims.Exp)
	if !ok {
		return time.Time{}, time.Time{}, false
	}
	if claims.Iat != nil {
		iat, _ = numericDate(*claims.Iat)
	}
	return exp, iat, true
}

// numericDate converts a JWT NumericDate, seconds since the epoch.
func numericDate(n json.Number) (time.Time, bool) {
	f, err := n.Float64()
	// Beyond 1e10 (year 2286) the value is nonsense and would overflow
	// time.Duration.
	if err != nil || f <= 0 || f > 1e10 {
		return time.Time{}, false
	}
	return time.Unix(0, 0).Add(time.Duration(f * float64(time.Second))), true
}

package clientassertion

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

const (
	// maxCacheTime bounds how long an assertion is reused, whatever its
	// claims say: kube-apiserver can extend a token's expiry to a year while
	// the kubelet still replaces the file far sooner. It is measured as time
	// elapsed since the read, so a wall clock step does not stretch it.
	maxCacheTime = 10 * time.Minute
	// unknownLifetimeCacheTime is how long an assertion without a readable
	// exp claim is reused.
	unknownLifetimeCacheTime = time.Minute
	// minRereadInterval is the least time between two attempts to read the
	// file, successful or not, so that a file the platform has not replaced
	// yet, or cannot be read, is not read for every request.
	minRereadInterval = 10 * time.Second
	// staleGrace is how long after it is due a cached assertion is still
	// sent while the file cannot be read, for example while the kubelet
	// replaces it. An assertion the provider refused is not.
	staleGrace = time.Minute
	// rotationFraction is the share of its lifetime after which an assertion
	// is read again: the kubelet replaces a projected service account token
	// once it reaches 80% of its lifetime.
	rotationFraction = 0.8
	// maxNumericDate is the largest exp or iat accepted, in seconds since the
	// epoch (year 5138). Larger values are nonsense.
	maxNumericDate = 1e11
)

// source reads the assertion file and caches its content. The file is read
// again when the assertion is due: at rotationFraction of its lifetime, after
// maxCacheTime, once it has expired, or after invalidate. Attempts to read are
// at least minRereadInterval apart.
//
// The cached assertion is reused for many requests, so a provider that accepts
// each assertion only once (by its jti) cannot be used with it. A Kubernetes
// projected service account token is itself meant to be reused until the
// kubelet replaces it.
type source struct {
	path string
	now  func() time.Time

	mu         sync.Mutex
	assertion  string    // the last assertion read, "" before the first read
	generation uint64    // incremented on every read that changes assertion
	expiry     time.Time // exp of assertion, zero when unknown
	readAt     time.Time // when assertion was read
	refreshAt  time.Time // when to read the file again
	attemptAt  time.Time // when the last read was attempted, successful or not
	readErr    error     // error of the last attempt, nil when it succeeded
	staleAt    time.Time // when the assertion may no longer stand in for a failed read
	refused    bool      // the token endpoint refused the assertion
}

func newSource(path string) *source {
	return &source{path: path, now: time.Now}
}

// Assertion returns the assertion to send and its generation, reading the file
// when it is due. It refuses an expired assertion.
func (s *source) Assertion() (string, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	if !s.due(now) || (!s.attemptAt.IsZero() && now.Sub(s.attemptAt) < minRereadInterval) {
		return s.current(now)
	}

	s.attemptAt = now
	assertion, err := ReadFile(s.path)
	if err != nil {
		// Keep a cached assertion that has not expired: the file may be
		// replaced in a moment, and the token endpoint will tell.
		s.readErr = err
		return s.current(s.now())
	}
	s.readErr = nil
	s.refused = false
	// Sample the clock after the read and the parsing, so that a slow read
	// cannot hand out an assertion that expired meanwhile.
	now = s.now()
	if assertion != s.assertion {
		s.generation++
	}
	s.assertion = assertion
	s.readAt = now
	s.expiry, s.refreshAt = schedule(assertion, now)
	s.staleAt = s.refreshAt.Add(staleGrace)
	return s.current(now)
}

// due reports whether the file should be read again.
func (s *source) due(now time.Time) bool {
	return s.assertion == "" ||
		!now.Before(s.refreshAt) ||
		now.Sub(s.readAt) >= maxCacheTime ||
		(!s.expiry.IsZero() && !now.Before(s.expiry))
}

// current returns the cached assertion, or why there is none to send.
func (s *source) current(now time.Time) (string, uint64, error) {
	if s.assertion == "" {
		if s.readErr != nil {
			return "", 0, s.readErr
		}
		return "", 0, fmt.Errorf("read client assertion: %s not read yet", s.path)
	}
	if !s.expiry.IsZero() && !now.Before(s.expiry) {
		// The token endpoint would only refuse it, so say why instead.
		return "", 0, fmt.Errorf("client assertion in %s expired at %s", s.path, s.expiry.UTC().Format(time.RFC3339))
	}
	// The file could not be read again: the cached assertion stands in for
	// it only for a while, and not once the provider refused it.
	if s.readErr != nil && (s.refused || !now.Before(s.staleAt)) {
		return "", 0, s.readErr
	}
	return s.assertion, s.generation, nil
}

// invalidate makes the next call read the file again, subject to
// minRereadInterval, if generation is still the cached assertion: the token
// endpoint refused it, so it may have been replaced early. A refusal of an
// older assertion says nothing about the current one.
func (s *source) invalidate(generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation == s.generation {
		s.refreshAt = time.Time{}
		s.refused = true
	}
}

// schedule returns when assertion expires, zero when unknown, and when to read
// the file again, at most maxCacheTime after now.
func schedule(assertion string, now time.Time) (expiry, refreshAt time.Time) {
	refreshAt = now.Add(maxCacheTime)
	exp, iat := claims(assertion)
	if exp.IsZero() {
		return time.Time{}, now.Add(unknownLifetimeCacheTime)
	}
	if iat.IsZero() || iat.After(now) {
		iat = now
	}
	if exp.After(iat) {
		// Sub saturates rather than overflows for a far exp.
		rotation := iat.Add(time.Duration(float64(exp.Sub(iat)) * rotationFraction))
		if rotation.Before(refreshAt) {
			refreshAt = rotation
		}
	}
	return exp, refreshAt
}

// claims reads the exp and iat claims of a JWT without verifying it: the values
// only decide when to read the file again and whether to send the token. Each
// is zero when absent or unreadable, and decoded on its own, so a malformed iat
// does not hide a valid exp.
func claims(assertion string) (exp, iat time.Time) {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return time.Time{}, time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, time.Time{}
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return time.Time{}, time.Time{}
	}
	return numericDate(raw["exp"]), numericDate(raw["iat"])
}

// numericDate decodes a JWT NumericDate, seconds since the epoch (RFC 7519 §2).
// It returns zero for a missing, non-numeric or out of range value. A value at
// or before the epoch is a date in the past, not an unknown one: it returns
// the epoch.
func numericDate(raw json.RawMessage) time.Time {
	if raw == nil {
		return time.Time{}
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || f > maxNumericDate {
		return time.Time{}
	}
	if f <= 0 {
		return time.Unix(0, 0)
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9))
}

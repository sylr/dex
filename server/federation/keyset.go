package federation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// keysMaxAge is how long fetched keys are used before they must be
	// fetched again, so that a key the issuer removed stops being trusted.
	keysMaxAge = time.Hour
	// keysRefreshAhead is when keys are fetched again in the background,
	// before keysMaxAge, so that requests rarely wait for a fetch.
	keysRefreshAhead = keysMaxAge - 5*time.Minute
	// keysMaxStale is how long keys are still used when fetching them again
	// fails: an issuer that cannot be reached does not stop authentication
	// at once, but its old keys are not trusted forever. A key set the issuer
	// serves empty is not a failure: it revokes the keys at once.
	keysMaxStale = 24 * time.Hour
	// minFetchInterval is the least time between two attempts to fetch keys,
	// so that tokens with unknown key IDs cannot make dex fetch keys for
	// every request.
	minFetchInterval = 30 * time.Second
	// fetchTimeout bounds a fetch of keys, discovery included.
	fetchTimeout = 10 * time.Second
	// maxDocumentSize bounds a discovery or JWKS document, fetched or read.
	maxDocumentSize = 1 << 20
	// minRSAKeySize is the smallest RSA key accepted, in bits.
	minRSAKeySize = 2048
)

// keySet verifies signatures with the keys of one key source. Verifications
// read a published snapshot of the keys; a fetch runs in its own goroutine,
// shared by all the callers that wait for it, and never holds the lock.
type keySet struct {
	name  string // for errors: the source of the keys, without query
	fetch func(ctx context.Context) ([]jose.JSONWebKey, error)
	now   func() time.Time

	mu        sync.Mutex
	snap      *snapshot     // the last keys fetched, nil before the first
	attemptAt time.Time     // of the last fetch, successful or not
	fetchErr  error         // of the last fetch
	inflight  chan struct{} // closed when the running fetch ends
}

// snapshot is a set of keys as fetched at a time. It is never modified.
type snapshot struct {
	keys       []jose.JSONWebKey
	fetchedAt  time.Time
	generation uint64
}

// verify returns the payload of jws if one of the keys signed it. When the
// token's key ID is unknown, it fetches the keys again, if minFetchInterval
// allows, in case the issuer rotated them.
func (s *keySet) verify(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	snap, err := s.keys(ctx, 0)
	if err != nil {
		return nil, err
	}
	payload, known := verifyWith(snap.keys, jws)
	if payload != nil {
		return payload, nil
	}
	if !known {
		// Keys another request installed meanwhile count as well.
		if next, err := s.keys(ctx, snap.generation); err == nil && next.generation != snap.generation {
			if payload, _ := verifyWith(next.keys, jws); payload != nil {
				return payload, nil
			}
		}
	}
	return nil, fmt.Errorf("no key of %s verifies the signature", s.name)
}

// keys returns the keys to verify with. With stale zero, it waits for a fetch
// only when there are no keys or they are older than keysMaxAge, and starts
// one in the background after keysRefreshAhead. With stale set to the
// generation of keys that did not verify a token, it waits for newer keys,
// fetching them if minFetchInterval allows. Waiting stops when ctx is done.
func (s *keySet) keys(ctx context.Context, stale uint64) (*snapshot, error) {
	for {
		s.mu.Lock()
		now := s.now()
		snap := s.snap
		switch {
		case snap == nil, now.Sub(snap.fetchedAt) >= keysMaxAge:
			// Wait for keys.
		case stale != 0:
			if snap.generation != stale {
				s.mu.Unlock()
				return snap, nil
			}
			// Wait for newer keys.
		case now.Sub(snap.fetchedAt) >= keysRefreshAhead:
			s.startFetchLocked(now)
			s.mu.Unlock()
			return snap, nil
		default:
			s.mu.Unlock()
			return snap, nil
		}
		if !s.startFetchLocked(now) {
			// Throttled: make do with the keys there are.
			defer s.mu.Unlock()
			return s.usableLocked(now)
		}
		done := s.inflight
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-done:
		}
		// The fetch ended. Look again: its attempt time throttles another
		// fetch, so the loop ends.
	}
}

// startFetchLocked starts a fetch unless one is running or minFetchInterval
// has not passed since the last attempt. It reports whether a fetch runs.
func (s *keySet) startFetchLocked(now time.Time) bool {
	if s.inflight != nil {
		return true
	}
	if !s.attemptAt.IsZero() && now.Sub(s.attemptAt) < minFetchInterval {
		return false
	}
	s.attemptAt = now
	done := make(chan struct{})
	s.inflight = done
	go func() {
		// The fetch serves every request, so no request's context bounds it.
		ctx, cancel := context.WithTimeout(context.Background(), fetchTimeout)
		keys, err := s.fetch(ctx)
		cancel()

		s.mu.Lock()
		defer s.mu.Unlock()
		s.fetchErr = err
		if err == nil {
			generation := uint64(1)
			if s.snap != nil {
				generation = s.snap.generation + 1
			}
			s.snap = &snapshot{keys: keys, fetchedAt: s.now(), generation: generation}
		}
		s.inflight = nil
		close(done)
	}()
	return true
}

// usableLocked returns the keys unless there are none or they are older
// than keysMaxStale.
func (s *keySet) usableLocked(now time.Time) (*snapshot, error) {
	if s.snap == nil || now.Sub(s.snap.fetchedAt) >= keysMaxStale {
		if s.fetchErr != nil {
			return nil, fmt.Errorf("get keys of %s: %w", s.name, s.fetchErr)
		}
		return nil, fmt.Errorf("no keys of %s", s.name)
	}
	return s.snap, nil
}

// verifyWith returns the payload of jws if one of keys signed it. A key is
// tried only if its key ID and algorithm, when set, match the token's. known
// reports whether the token names a key ID that one of keys has: then fetching
// the keys again would not help.
func verifyWith(keys []jose.JSONWebKey, jws *jose.JSONWebSignature) (payload []byte, known bool) {
	header := jws.Signatures[0].Header
	for i := range keys {
		key := &keys[i]
		if header.KeyID != "" && key.KeyID != header.KeyID {
			continue
		}
		known = known || header.KeyID != ""
		if key.Algorithm != "" && key.Algorithm != header.Algorithm {
			continue
		}
		if !keyFits(key.Key, jose.SignatureAlgorithm(header.Algorithm)) {
			continue
		}
		if payload, err := jws.Verify(key); err == nil {
			return payload, true
		}
	}
	return nil, known
}

// keyFits reports whether key can verify alg: an RSA key of at least
// minRSAKeySize bits for RS256, a P-256 key for ES256.
func keyFits(key any, alg jose.SignatureAlgorithm) bool {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return alg == jose.RS256 && k.N.BitLen() >= minRSAKeySize
	case *ecdsa.PublicKey:
		return alg == jose.ES256 && k.Curve == elliptic.P256()
	default:
		return false
	}
}

// parseJWKS parses a JSON Web Key Set, keeping the public keys that can verify
// RS256 or ES256 signatures. Other keys are skipped rather than failing the
// whole set. A set with no such key is valid: the issuer has none to trust.
func parseJWKS(data []byte) ([]jose.JSONWebKey, error) {
	var set struct {
		Keys *[]json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS: %v", err)
	}
	if set.Keys == nil {
		return nil, errors.New("parse JWKS: no keys member")
	}
	keys := make([]jose.JSONWebKey, 0, len(*set.Keys))
	for _, raw := range *set.Keys {
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON(raw); err != nil {
			continue
		}
		// go-jose does not keep key_ops (RFC 7517 §4.3).
		var ops struct {
			KeyOps *[]string `json:"key_ops"`
		}
		if err := json.Unmarshal(raw, &ops); err != nil {
			continue
		}
		switch {
		case !key.IsPublic() || !key.Valid():
		case key.Use != "" && key.Use != "sig":
		case ops.KeyOps != nil && !slices.Contains(*ops.KeyOps, "verify"):
		case key.Algorithm != "" && key.Algorithm != string(jose.RS256) && key.Algorithm != string(jose.ES256):
		case !keyFits(key.Key, jose.RS256) && !keyFits(key.Key, jose.ES256):
		default:
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// fileKeys returns a fetch function that reads a JWKS file, for example a
// cluster's keys copied from its /openid/v1/jwks endpoint into a ConfigMap.
func fileKeys(path string) func(context.Context) ([]jose.JSONWebKey, error) {
	return func(context.Context) ([]jose.JSONWebKey, error) {
		data, err := readFile(path)
		if err != nil {
			return nil, err
		}
		keys, err := parseJWKS(data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return keys, nil
	}
}

// readFile reads a regular file of at most maxDocumentSize bytes. A FIFO or
// a device would block or never end.
func readFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxDocumentSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxDocumentSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxDocumentSize)
	}
	return data, nil
}

// urlKeys returns a fetch function that gets a JWKS document from jwksURL.
func urlKeys(client *http.Client, jwksURL string) func(context.Context) ([]jose.JSONWebKey, error) {
	return func(ctx context.Context) ([]jose.JSONWebKey, error) {
		data, err := get(ctx, client, jwksURL)
		if err != nil {
			return nil, err
		}
		return parseJWKS(data)
	}
}

// discoveredKeys returns a fetch function that finds the JWKS URL of issuer
// with OpenID Connect discovery, then gets the keys. Discovery is done again
// with every fetch, so a jwks_uri the issuer changes is followed. The
// jwks_uri must be on the issuer's origin: a discovery document cannot send
// dex to another host; use jwksURL for keys served elsewhere.
func discoveredKeys(client *http.Client, issuer string) func(context.Context) ([]jose.JSONWebKey, error) {
	discoveryURL := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	return func(ctx context.Context) ([]jose.JSONWebKey, error) {
		data, err := get(ctx, client, discoveryURL)
		if err != nil {
			return nil, err
		}
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
		}
		if err := json.Unmarshal(data, &doc); err != nil {
			return nil, fmt.Errorf("parse %s: %v", redactURL(discoveryURL), err)
		}
		// OpenID Connect Discovery §4.3: the issuer must be the one asked.
		if doc.Issuer != issuer {
			return nil, fmt.Errorf("%s gives another issuer", redactURL(discoveryURL))
		}
		if err := checkURL(doc.JWKSURI); err != nil {
			return nil, fmt.Errorf("jwks_uri of %s: %v", redactURL(discoveryURL), err)
		}
		if !sameOrigin(issuer, doc.JWKSURI) {
			return nil, fmt.Errorf("jwks_uri of %s is not on the issuer's host: set jwksURL to trust it", redactURL(discoveryURL))
		}
		data, err = get(ctx, client, doc.JWKSURI)
		if err != nil {
			return nil, err
		}
		return parseJWKS(data)
	}
}

// sameOrigin reports whether two URLs have the same scheme, host and port.
func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	return errA == nil && errB == nil &&
		strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

// get returns the body of a 200 response to a GET of rawURL. Its errors name
// the URL without its query, which may hold credentials.
func get(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	name := redactURL(rawURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("GET %s: invalid request", name)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, fmt.Errorf("GET %s: %v", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", name, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentSize+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %v", name, err)
	}
	if len(data) > maxDocumentSize {
		return nil, fmt.Errorf("GET %s: response larger than %d bytes", name, maxDocumentSize)
	}
	return data, nil
}

// redactURL returns rawURL without its query or credentials.
func redactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "(invalid URL)"
	}
	if u.RawQuery != "" {
		u.RawQuery = "..."
	}
	u.User = nil
	return u.String()
}

// newHTTPClient returns the client that fetches keys: it trusts the
// certificates in caFile, or the system's when caFile is empty, and does not
// follow redirects.
func newHTTPClient(caFile string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := readFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{
		Transport: transport,
		Timeout:   fetchTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// checkURL requires an absolute https URL, or http to a loopback host, with
// no credentials and no fragment.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid URL")
	}
	switch {
	case u.Host == "":
		return fmt.Errorf("%q is not an absolute URL", redactURL(raw))
	case u.User != nil:
		return fmt.Errorf("%q holds credentials", redactURL(raw))
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return fmt.Errorf("%q has a fragment", redactURL(raw))
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && isLoopback(u.Hostname()):
		return nil
	default:
		return fmt.Errorf("%q must use https", redactURL(raw))
	}
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

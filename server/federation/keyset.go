package federation

import (
	"context"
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
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// keysMaxAge is how long fetched keys are used before they are fetched
	// again, so that a key the issuer removed stops being trusted.
	keysMaxAge = time.Hour
	// keysMaxStale is how long keys are still used when fetching them again
	// fails: an issuer that cannot be reached does not stop authentication
	// at once, but its old keys are not trusted forever.
	keysMaxStale = 24 * time.Hour
	// minFetchInterval is the least time between two attempts to fetch keys,
	// so that tokens with unknown key IDs cannot make dex fetch keys for
	// every request.
	minFetchInterval = 30 * time.Second
	// fetchTimeout bounds a fetch of keys, discovery included.
	fetchTimeout = 10 * time.Second
	// maxDocumentSize bounds a discovery or JWKS document.
	maxDocumentSize = 1 << 20
)

// keySet verifies signatures with the keys of one key source.
type keySet struct {
	name  string // for errors: the source of the keys
	fetch func(ctx context.Context) ([]jose.JSONWebKey, error)
	now   func() time.Time

	mu        sync.Mutex
	keys      []jose.JSONWebKey
	fetchedAt time.Time // of keys
	attemptAt time.Time // of the last fetch, successful or not
	fetchErr  error     // of the last fetch
}

// verify returns the payload of jws if one of the keys signed it. When no
// key matches, it fetches the keys again, if minFetchInterval allows, in case
// the issuer rotated them.
func (s *keySet) verify(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	keys, fetched, err := s.get(ctx, false)
	if err != nil {
		return nil, err
	}
	if payload, ok := verifyWith(keys, jws); ok {
		return payload, nil
	}
	if !fetched {
		if keys, fetched, err = s.get(ctx, true); err != nil {
			return nil, err
		}
		if payload, ok := verifyWith(keys, jws); fetched && ok {
			return payload, nil
		}
	}
	return nil, fmt.Errorf("no key of %s verifies the signature", s.name)
}

// get returns the keys, fetching them first when they are missing, older
// than keysMaxAge, or force is set, and minFetchInterval has passed since the
// last attempt. fetched reports whether the keys were just fetched.
func (s *keySet) get(ctx context.Context, force bool) (keys []jose.JSONWebKey, fetched bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	due := force || s.keys == nil || now.Sub(s.fetchedAt) >= keysMaxAge
	if due && (s.attemptAt.IsZero() || now.Sub(s.attemptAt) >= minFetchInterval) {
		s.attemptAt = now
		// The fetch outlives a canceled request: its result serves others.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchTimeout)
		keys, err := s.fetch(fetchCtx)
		cancel()
		s.fetchErr = err
		if err == nil {
			s.keys, s.fetchedAt, fetched = keys, s.now(), true
		}
	}
	if s.keys == nil || now.Sub(s.fetchedAt) >= keysMaxStale {
		if s.fetchErr != nil {
			return nil, false, fmt.Errorf("get keys of %s: %w", s.name, s.fetchErr)
		}
		return nil, false, fmt.Errorf("no keys of %s", s.name)
	}
	return s.keys, fetched, nil
}

// verifyWith returns the payload of jws if one of keys signed it. A key is
// tried only if its key ID and algorithm, when set, match the token's.
func verifyWith(keys []jose.JSONWebKey, jws *jose.JSONWebSignature) ([]byte, bool) {
	header := jws.Signatures[0].Header
	for i := range keys {
		key := &keys[i]
		if header.KeyID != "" && key.KeyID != header.KeyID {
			continue
		}
		if key.Algorithm != "" && key.Algorithm != header.Algorithm {
			continue
		}
		if payload, err := jws.Verify(key); err == nil {
			return payload, true
		}
	}
	return nil, false
}

// parseJWKS parses a JSON Web Key Set, keeping the public signing keys. Keys
// of other types, or that go-jose cannot parse, are skipped rather than
// failing the whole set.
func parseJWKS(data []byte) ([]jose.JSONWebKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS: %v", err)
	}
	keys := make([]jose.JSONWebKey, 0, len(set.Keys))
	for _, raw := range set.Keys {
		var key jose.JSONWebKey
		if err := key.UnmarshalJSON(raw); err != nil {
			continue
		}
		if !key.IsPublic() || !key.Valid() || (key.Use != "" && key.Use != "sig") {
			continue
		}
		keys = append(keys, key)
	}
	if len(keys) == 0 {
		return nil, errors.New("JWKS holds no public signing key")
	}
	return keys, nil
}

// fileKeys returns a fetch function that reads a JWKS file, for example a
// cluster's keys copied from its /openid/v1/jwks endpoint into a ConfigMap.
func fileKeys(path string) func(context.Context) ([]jose.JSONWebKey, error) {
	return func(context.Context) ([]jose.JSONWebKey, error) {
		data, err := os.ReadFile(path)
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
// with every fetch, so a jwks_uri the issuer changes is followed.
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
			return nil, fmt.Errorf("parse %s: %v", discoveryURL, err)
		}
		// OpenID Connect Discovery §4.3: the issuer must be the one asked.
		if doc.Issuer != issuer {
			return nil, fmt.Errorf("%s gives issuer %q, want %q", discoveryURL, doc.Issuer, issuer)
		}
		if err := checkURL(doc.JWKSURI); err != nil {
			return nil, fmt.Errorf("jwks_uri of %s: %v", discoveryURL, err)
		}
		data, err = get(ctx, client, doc.JWKSURI)
		if err != nil {
			return nil, err
		}
		return parseJWKS(data)
	}
}

// get returns the body of a 200 response to a GET of rawURL.
func get(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", rawURL, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentSize+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %v", rawURL, err)
	}
	if len(data) > maxDocumentSize {
		return nil, fmt.Errorf("GET %s: response larger than %d bytes", rawURL, maxDocumentSize)
	}
	return data, nil
}

// newHTTPClient returns the client that fetches keys: it trusts the
// certificates in caFile, or the system's when caFile is empty, and does not
// follow redirects.
func newHTTPClient(caFile string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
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
		return err
	}
	switch {
	case u.Host == "":
		return fmt.Errorf("%q is not an absolute URL", raw)
	case u.User != nil:
		return fmt.Errorf("%q holds credentials", raw)
	case u.Fragment != "" || strings.Contains(raw, "#"):
		return fmt.Errorf("%q has a fragment", raw)
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && isLoopback(u.Hostname()):
		return nil
	default:
		return fmt.Errorf("%q must use https", raw)
	}
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

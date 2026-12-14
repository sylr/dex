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
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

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
	name   string // for errors: the source of the keys, without query
	fetch  func(ctx context.Context) ([]jose.JSONWebKey, error)
	now    func() time.Time
	logger *slog.Logger

	mu        sync.Mutex
	snap      *snapshot     // the last keys fetched, nil before the first
	attemptAt time.Time     // of the last fetch, successful or not
	fetchErr  error         // of the last fetch
	inflight  chan struct{} // closed when the running fetch ends
}

// snapshot is a set of keys as fetched at a time. It is never modified, so a
// newer set is told by its pointer.
type snapshot struct {
	keys      []jose.JSONWebKey
	fetchedAt time.Time
}

// verify returns the payload of jws if one of the keys signed it. When the
// token names a key ID that no key has, it fetches the keys again, if
// minFetchInterval allows, in case the issuer rotated them. Otherwise it only
// tries keys another request installed meanwhile.
func (s *keySet) verify(ctx context.Context, jws *jose.JSONWebSignature) ([]byte, error) {
	snap, err := s.keys(ctx, nil)
	if err != nil {
		return nil, err
	}
	payload, known := verifyWith(snap.keys, jws)
	if payload != nil {
		return payload, nil
	}
	next := s.published()
	if !known && jws.Signatures[0].Header.KeyID != "" {
		if next, err = s.keys(ctx, snap); err != nil {
			return nil, err
		}
	}
	if next != nil && next != snap {
		if payload, _ := verifyWith(next.keys, jws); payload != nil {
			return payload, nil
		}
	}
	return nil, fmt.Errorf("no key of %s verifies the signature", s.name)
}

// verifyCached returns the payload of jws if one of the keys already held,
// and not older than keysMaxAge, signed it. It never waits, but starts a
// fetch in the background after keysRefreshAhead, as keys does.
func (s *keySet) verifyCached(jws *jose.JSONWebSignature) []byte {
	s.mu.Lock()
	now := s.now()
	snap := s.snap
	if snap != nil && now.Sub(snap.fetchedAt) >= keysRefreshAhead {
		s.startFetchLocked(now)
	}
	s.mu.Unlock()
	if snap == nil || now.Sub(snap.fetchedAt) >= keysMaxAge {
		return nil
	}
	payload, _ := verifyWith(snap.keys, jws)
	return payload
}

// published returns the keys as they are, without fetching.
func (s *keySet) published() *snapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snap
}

// keys returns the keys to verify with. With stale nil, it waits for a fetch
// only when there are no keys or they are older than keysMaxAge, and starts
// one in the background after keysRefreshAhead. With stale set to keys that
// did not verify a token, it waits for newer keys, fetching them if
// minFetchInterval allows. Waiting stops when ctx is done.
func (s *keySet) keys(ctx context.Context, stale *snapshot) (*snapshot, error) {
	for {
		s.mu.Lock()
		now := s.now()
		snap := s.snap
		switch {
		case snap == nil, now.Sub(snap.fetchedAt) >= keysMaxAge:
			// Wait for keys.
		case stale != nil:
			if snap != stale {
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
			// A failed refresh leaves an unknown key ID unresolved, including
			// for retries during backoff. Cached signatures can still succeed.
			if stale != nil && stale == s.snap && s.fetchErr != nil {
				return nil, unavailableError{fmt.Errorf("refresh keys of %s: %w", s.name, s.fetchErr)}
			}
			return s.usableLocked(now)
		}
		done := s.inflight
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-done:
		}
		// The fetch ended. Look again: it set the attempt time when it
		// ended, which throttles another fetch, so the loop ends.
	}
}

// startFetchLocked starts a fetch unless one is running or minFetchInterval
// has not passed since the last attempt ended. It reports whether a fetch
// runs.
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
		// Throttle from the end of the attempt: a slow failure must not
		// start another fetch at once.
		s.attemptAt = s.now()
		s.fetchErr = err
		if err == nil {
			s.snap = &snapshot{keys: keys, fetchedAt: s.attemptAt}
		} else if s.snap != nil && s.attemptAt.Sub(s.snap.fetchedAt) < keysMaxStale {
			s.logger.Warn("federated keys could not be fetched: using the keys fetched before",
				"source", s.name, "fetched_at", s.snap.fetchedAt.UTC(), "until", s.snap.fetchedAt.Add(keysMaxStale).UTC(), "err", err)
		} else {
			s.logger.Error("federated keys could not be fetched", "source", s.name, "err", err)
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
			return nil, unavailableError{fmt.Errorf("get keys of %s: %w", s.name, s.fetchErr)}
		}
		return nil, unavailableError{fmt.Errorf("no keys of %s", s.name)}
	}
	return s.snap, nil
}

// unavailableError says that the keys to verify a token with are not
// available: the token was not found invalid, and may well be valid.
type unavailableError struct{ err error }

func (e unavailableError) Error() string { return e.err.Error() }
func (e unavailableError) Unwrap() error { return e.err }

// Unavailable reports that verification may succeed later.
func (unavailableError) Unavailable() bool { return true }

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

// jwkMembers are the JWK members kept for go-jose: the public key and its
// metadata. A key with private members is refused.
var jwkMembers = []string{"kty", "kid", "use", "alg", "n", "e", "crv", "x", "y"}

// privateMembers are the private key members of RSA and EC JWKs (RFC 7518 §6).
var privateMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// parseJWKS parses a JSON Web Key Set, keeping the public keys that can verify
// RS256 or ES256 signatures. Other keys are skipped rather than failing the
// whole set. A set with no such key is valid: the issuer has none to trust.
// Members are read by their exact names: encoding/json, and go-jose with it,
// would match them case-insensitively.
func parseJWKS(data []byte) ([]jose.JSONWebKey, error) {
	var set map[string]json.RawMessage
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS: %v", err)
	}
	var rawKeys []json.RawMessage
	if r, ok := set["keys"]; !ok || isNull(r) || json.Unmarshal(r, &rawKeys) != nil {
		return nil, errors.New("parse JWKS: keys must be an array")
	}
	keys := make([]jose.JSONWebKey, 0, len(rawKeys))
	for _, raw := range rawKeys {
		if key, ok := parseJWK(raw); ok {
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// parseJWK parses one key of a JWKS, reporting whether it is kept.
func parseJWK(raw json.RawMessage) (jose.JSONWebKey, bool) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return jose.JSONWebKey{}, false
	}
	for _, name := range privateMembers {
		if _, ok := members[name]; ok {
			return jose.JSONWebKey{}, false
		}
	}
	// key_ops, which go-jose does not keep (RFC 7517 §4.3), must allow
	// verify when present.
	if r, ok := members["key_ops"]; ok {
		var ops []string
		if isNull(r) || json.Unmarshal(r, &ops) != nil || !slices.Contains(ops, "verify") {
			return jose.JSONWebKey{}, false
		}
	}
	kept := make(map[string]json.RawMessage, len(jwkMembers))
	for _, name := range jwkMembers {
		if r, ok := members[name]; ok {
			kept[name] = r
		}
	}
	canonical, err := json.Marshal(kept)
	if err != nil {
		return jose.JSONWebKey{}, false
	}
	var key jose.JSONWebKey
	if err := key.UnmarshalJSON(canonical); err != nil {
		return jose.JSONWebKey{}, false
	}
	switch {
	case !key.IsPublic() || !key.Valid():
	case key.Use != "" && key.Use != "sig":
	case key.Algorithm != "" && !keyFits(key.Key, jose.SignatureAlgorithm(key.Algorithm)):
	case key.Algorithm == "" && !keyFits(key.Key, jose.RS256) && !keyFits(key.Key, jose.ES256):
	default:
		return key, true
	}
	return jose.JSONWebKey{}, false
}

func isNull(raw json.RawMessage) bool {
	return string(raw) == "null"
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

// readFile reads a regular file of at most maxDocumentSize bytes. The path is
// checked before it is opened, because opening a FIFO blocks until a writer
// comes, and the opened file again, in case the path changed meanwhile.
// Symbolic links, such as a ConfigMap volume's, are followed.
func readFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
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
// Ports are compared as numbers, with the scheme's default when omitted; IP
// addresses as addresses, zone included exactly; host names in ASCII,
// ignoring case. A host name that is not ASCII is never the same: Unicode
// case folding could equate names that resolve differently.
func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || !strings.EqualFold(ua.Scheme, ub.Scheme) {
		return false
	}
	portA, okA := effectivePort(ua)
	portB, okB := effectivePort(ub)
	if !okA || !okB || portA != portB {
		return false
	}
	hostA, hostB := ua.Hostname(), ub.Hostname()
	ipA, errA := netip.ParseAddr(hostA)
	ipB, errB := netip.ParseAddr(hostB)
	switch {
	case errA == nil && errB == nil:
		return ipA == ipB
	case errA == nil || errB == nil:
		return false
	case !isASCII(hostA) || !isASCII(hostB):
		return false
	default:
		return strings.EqualFold(hostA, hostB)
	}
}

func effectivePort(u *url.URL) (int, bool) {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return n, err == nil && n > 0 && n < 65536
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return 443, true
	case "http":
		return 80, true
	default:
		return 0, false
	}
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// get returns the body of a 200 response to a GET of rawURL. Its errors name
// the URL without its query, which may hold credentials, and describe a
// failure by its kind only: a transport error can quote a redirect's
// Location, and a status its peer's reason text.
func get(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	name := redactURL(rawURL)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("GET %s: invalid request", name)
	}
	// kube-apiserver serves its keys only as application/jwk-set+json.
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %s", name, failureKind(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", name, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDocumentSize+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: reading the response failed", name)
	}
	if len(data) > maxDocumentSize {
		return nil, fmt.Errorf("GET %s: response larger than %d bytes", name, maxDocumentSize)
	}
	return data, nil
}

// failureKind describes a transport error without quoting it.
func failureKind(err error) string {
	var (
		certErr     *tls.CertificateVerificationError
		unknownAuth x509.UnknownAuthorityError
		hostErr     x509.HostnameError
		invalidErr  x509.CertificateInvalidError
		dnsErr      *net.DNSError
		opErr       *net.OpError
	)
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "timed out or canceled"
	case errors.As(err, &certErr), errors.As(err, &unknownAuth), errors.As(err, &hostErr), errors.As(err, &invalidErr):
		return "server certificate not trusted"
	case errors.As(err, &dnsErr):
		return "host name not resolved"
	case errors.As(err, &opErr):
		return "connection failed"
	default:
		return "request failed"
	}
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

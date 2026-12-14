package federation

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	dexIssuer = "https://dex.example.com"
	k8sIssuer = "https://kubernetes.default.svc.cluster.local"
	subject   = "system:serviceaccount:auth:dex-a"
	clientID  = "dex-a"
	saUID     = "6f1c2b8e-1d6a-4c55-9a3c-3a1e1b8e0f42"
)

var epoch = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// signer signs tokens with a key, as a cluster's kube-apiserver would.
type signer struct {
	kid string
	alg jose.SignatureAlgorithm
	key crypto.Signer
}

func newRSASigner(t *testing.T, kid string) *signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{kid: kid, alg: jose.RS256, key: key}
}

func newECSigner(t *testing.T, kid string) *signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{kid: kid, alg: jose.ES256, key: key}
}

func (s *signer) jwk() jose.JSONWebKey {
	return jose.JSONWebKey{Key: s.key.Public(), KeyID: s.kid, Algorithm: string(s.alg), Use: "sig"}
}

func (s *signer) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: s.alg, Key: jose.JSONWebKey{Key: s.key, KeyID: s.kid}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jws, err := sig.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	token, err := jws.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// claimsAt returns the claims of a projected service account token issued at
// iat for an hour.
func claimsAt(iat time.Time) map[string]any {
	return map[string]any{
		"iss": k8sIssuer,
		"sub": subject,
		"aud": []string{dexIssuer},
		"iat": iat.Unix(),
		"nbf": iat.Unix(),
		"exp": iat.Add(time.Hour).Unix(),
		"kubernetes.io": map[string]any{
			"namespace":      "auth",
			"serviceaccount": map[string]any{"name": "dex-a", "uid": saUID},
		},
	}
}

func jwks(t *testing.T, signers ...*signer) []byte {
	t.Helper()
	set := jose.JSONWebKeySet{}
	for _, s := range signers {
		set.Keys = append(set.Keys, s.jwk())
	}
	data, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newVerifier(t *testing.T, now *clock, creds ...Credential) *Verifier {
	t.Helper()
	v, err := New(Config{Audience: dexIssuer, Clients: map[string]Client{clientID: {Credentials: creds}}, Now: now.Now})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return v
}

func TestVerifyClientAssertion(t *testing.T) {
	for _, s := range []*signer{newRSASigner(t, "rsa"), newECSigner(t, "ec")} {
		t.Run(string(s.alg), func(t *testing.T) {
			now := &clock{now: epoch}
			v := newVerifier(t, now, Credential{
				Issuer: k8sIssuer, Subject: subject, ServiceAccountUID: saUID,
				JWKSFile: writeFile(t, "jwks.json", jwks(t, s)),
			})
			if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, claimsAt(epoch))); err != nil {
				t.Errorf("VerifyClientAssertion: %v", err)
			}
		})
	}
}

func TestVerifyClientAssertionRejects(t *testing.T) {
	s := newRSASigner(t, "rsa")
	other := newRSASigner(t, "rsa") // same key ID, another key
	path := writeFile(t, "jwks.json", jwks(t, s))

	with := func(change func(map[string]any)) map[string]any {
		c := claimsAt(epoch)
		change(c)
		return c
	}
	for _, tc := range []struct {
		name   string
		client string
		token  func() string
		want   string
	}{
		{"unknown client", "other", func() string { return s.sign(t, claimsAt(epoch)) }, "no federated credentials"},
		{"other issuer", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { c["iss"] = "https://other.example.com" }))
		}, "no federated credential"},
		{"other subject", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { c["sub"] = "system:serviceaccount:auth:other" }))
		}, "no federated credential"},
		{"signed by another key", clientID, func() string { return other.sign(t, claimsAt(epoch)) }, "verifies the signature"},
		{"other audience", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { c["aud"] = "https://api.example.com" }))
		}, "audience"},
		{"string audience", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { c["aud"] = dexIssuer }))
		}, ""},
		{"second audience", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { c["aud"] = []string{dexIssuer, "https://api.example.com"} }))
		}, "want only"},
		{"no audience", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { delete(c, "aud") }))
		}, "audience"},
		{"expired", clientID, func() string { return s.sign(t, claimsAt(epoch.Add(-2*time.Hour))) }, "expired"},
		{"expired within skew", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { c["exp"] = epoch.Add(-clockSkew / 2).Unix() }))
		}, ""},
		{"no exp", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { delete(c, "exp") }))
		}, "no exp"},
		{"no iat", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { delete(c, "iat") }))
		}, "no iat"},
		{"issued in the future", clientID, func() string { return s.sign(t, claimsAt(epoch.Add(time.Minute))) }, "future"},
		{"older than maxTokenAge", clientID, func() string {
			// kube-apiserver extended the expiry to a year.
			return s.sign(t, with(func(c map[string]any) {
				c["iat"] = epoch.Add(-2 * time.Hour).Unix()
				c["exp"] = epoch.Add(365 * 24 * time.Hour).Unix()
			}))
		}, "older than"},
		{"not yet valid", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { c["nbf"] = epoch.Add(time.Minute).Unix() }))
		}, "not valid before"},
		{"recreated service account", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) {
				c["kubernetes.io"] = map[string]any{"serviceaccount": map[string]any{"name": "dex-a", "uid": "another"}}
			}))
		}, "service account UID"},
		{"no service account UID", clientID, func() string {
			return s.sign(t, with(func(c map[string]any) { delete(c, "kubernetes.io") }))
		}, "service account UID"},
		{"not a JWT", clientID, func() string { return "not-a-jwt" }, "malformed"},
		{"unsigned", clientID, func() string {
			return "eyJhbGciOiJub25lIn0." + strings.Split(s.sign(t, claimsAt(epoch)), ".")[1] + "."
		}, "malformed"},
		{"HS256", clientID, func() string {
			sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte("0123456789abcdef0123456789abcdef")}, nil)
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := json.Marshal(claimsAt(epoch))
			jws, err := sig.Sign(payload)
			if err != nil {
				t.Fatal(err)
			}
			token, _ := jws.CompactSerialize()
			return token
		}, "malformed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, &clock{now: epoch}, Credential{
				Issuer: k8sIssuer, Subject: subject, ServiceAccountUID: saUID, JWKSFile: path,
			})
			err := v.VerifyClientAssertion(t.Context(), tc.client, tc.token())
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("VerifyClientAssertion: %v", err)
			case tc.want != "" && err == nil:
				t.Errorf("VerifyClientAssertion succeeded, want an error with %q", tc.want)
			case tc.want != "" && !strings.Contains(err.Error(), tc.want):
				t.Errorf("VerifyClientAssertion: %v, want an error with %q", err, tc.want)
			}
		})
	}
}

// TestSameIssuerInSeveralClusters checks that clusters sharing the default
// kubeadm issuer and the subject are told apart by their keys.
func TestSameIssuerInSeveralClusters(t *testing.T) {
	east, west, rogue := newRSASigner(t, "east"), newRSASigner(t, "west"), newRSASigner(t, "east")
	v := newVerifier(t, &clock{now: epoch},
		Credential{Issuer: k8sIssuer, Subject: subject, JWKSFile: writeFile(t, "east.json", jwks(t, east))},
		Credential{Issuer: k8sIssuer, Subject: subject, JWKSFile: writeFile(t, "west.json", jwks(t, west))},
	)
	for _, s := range []*signer{east, west} {
		if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, claimsAt(epoch))); err != nil {
			t.Errorf("token of cluster %s: %v", s.kid, err)
		}
	}
	if err := v.VerifyClientAssertion(t.Context(), clientID, rogue.sign(t, claimsAt(epoch))); err == nil {
		t.Error("token of a third cluster accepted")
	}
}

// issuerServer serves OpenID Connect discovery and keys over TLS, as a
// Kubernetes API server with service account issuer discovery does.
type issuerServer struct {
	*httptest.Server
	caFile     string
	issuer     atomic.Value // string: the issuer in the discovery document
	jwksURI    atomic.Value // string: the jwks_uri in the discovery document
	keys       atomic.Value // []byte
	jwksFetchs atomic.Int32
	// beforeKeys, when set, runs before the keys are served.
	beforeKeys atomic.Value // func()
}

func newIssuerServer(t *testing.T, signers ...*signer) *issuerServer {
	t.Helper()
	s := &issuerServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"issuer":   s.issuer.Load().(string),
			"jwks_uri": s.jwksURI.Load().(string),
		})
	})
	mux.HandleFunc("/openid/v1/jwks", func(w http.ResponseWriter, r *http.Request) {
		// Like kube-apiserver, serve the keys only as application/jwk-set+json.
		if !strings.Contains(r.Header.Get("Accept"), "application/jwk-set+json") {
			http.Error(w, "not acceptable", http.StatusNotAcceptable)
			return
		}
		s.jwksFetchs.Add(1)
		if f, ok := s.beforeKeys.Load().(func()); ok && f != nil {
			f()
		}
		w.Write(s.keys.Load().([]byte))
	})
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/openid/v1/jwks", http.StatusFound)
	})
	s.Server = httptest.NewTLSServer(mux)
	t.Cleanup(s.Close)
	s.issuer.Store(s.URL)
	s.jwksURI.Store(s.URL + "/openid/v1/jwks")
	s.keys.Store(jwks(t, signers...))
	s.caFile = writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	return s
}

func (s *issuerServer) claims(iat time.Time) map[string]any {
	c := claimsAt(iat)
	c["iss"] = s.URL
	return c
}

func TestDiscovery(t *testing.T) {
	first := newRSASigner(t, "first")
	srv := newIssuerServer(t, first)
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})

	if err := v.VerifyClientAssertion(t.Context(), clientID, first.sign(t, srv.claims(epoch))); err != nil {
		t.Fatalf("VerifyClientAssertion: %v", err)
	}

	// The issuer rotates its key: a token with the new key ID makes dex
	// fetch the keys again, but not more often than minFetchInterval.
	second := newRSASigner(t, "second")
	srv.keys.Store(jwks(t, first, second))
	now.advance(minFetchInterval)
	if err := v.VerifyClientAssertion(t.Context(), clientID, second.sign(t, srv.claims(now.Now()))); err != nil {
		t.Fatalf("token signed with the new key: %v", err)
	}
	fetches := srv.jwksFetchs.Load()
	unknown := newRSASigner(t, "unknown")
	for range 3 {
		if err := v.VerifyClientAssertion(t.Context(), clientID, unknown.sign(t, srv.claims(now.Now()))); err == nil {
			t.Fatal("token signed with an unknown key accepted")
		}
	}
	if got := srv.jwksFetchs.Load(); got != fetches {
		t.Errorf("keys fetched %d times for unknown key IDs within minFetchInterval", got-fetches)
	}

	// A key the issuer removed stops being trusted after keysMaxAge.
	srv.keys.Store(jwks(t, second))
	now.advance(keysMaxAge)
	if err := v.VerifyClientAssertion(t.Context(), clientID, first.sign(t, srv.claims(now.Now()))); err == nil {
		t.Error("token signed with a removed key accepted")
	}
}

func TestDiscoveryIssuerMismatch(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	srv.issuer.Store("https://attacker.example.com")
	v := newVerifier(t, &clock{now: epoch}, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(epoch)))
	if err == nil || !strings.Contains(err.Error(), "gives another issuer") {
		t.Errorf("VerifyClientAssertion: %v, want an issuer mismatch", err)
	}
}

func TestJWKSURL(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	for _, tc := range []struct {
		name, path, caFile string
		ok                 bool
	}{
		{"trusted CA", "/openid/v1/jwks", srv.caFile, true},
		{"system CAs", "/openid/v1/jwks", "", false},
		{"redirect", "/redirect", srv.caFile, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, &clock{now: epoch}, Credential{
				Issuer: k8sIssuer, Subject: subject, JWKSURL: srv.URL + tc.path, CAFile: tc.caFile,
			})
			err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, claimsAt(epoch)))
			if (err == nil) != tc.ok {
				t.Errorf("VerifyClientAssertion: %v, want success %v", err, tc.ok)
			}
		})
	}
}

func TestStaleKeysExpire(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: k8sIssuer, Subject: subject, JWKSURL: srv.URL + "/openid/v1/jwks", CAFile: srv.caFile})
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, claimsAt(epoch))); err != nil {
		t.Fatal(err)
	}
	srv.Close()

	// The issuer is down: its keys are still used for a while.
	now.advance(keysMaxAge)
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, claimsAt(now.Now()))); err != nil {
		t.Errorf("keys not used while the issuer is down: %v", err)
	}
	now.advance(keysMaxStale - keysMaxAge)
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, claimsAt(now.Now()))); err == nil {
		t.Error("keys used past keysMaxStale")
	}
}

func TestNew(t *testing.T) {
	path := writeFile(t, "jwks.json", jwks(t, newRSASigner(t, "rsa")))
	for _, tc := range []struct {
		name  string
		creds []Credential
		want  string
	}{
		{"no issuer", []Credential{{Subject: subject, JWKSFile: path}}, "issuer is required"},
		{"no subject", []Credential{{Issuer: k8sIssuer, JWKSFile: path}}, "subject is required"},
		{"both key sources", []Credential{{Issuer: k8sIssuer, Subject: subject, JWKSFile: path, JWKSURL: "https://k8s.example.com/jwks"}}, "exclusive"},
		{"caFile with jwksFile", []Credential{{Issuer: k8sIssuer, Subject: subject, JWKSFile: path, CAFile: path}}, "caFile"},
		{"http jwksURL", []Credential{{Issuer: k8sIssuer, Subject: subject, JWKSURL: "http://k8s.example.com/jwks"}}, "https"},
		{"discovery of a non-URL issuer", []Credential{{Issuer: "kubernetes", Subject: subject}}, "discovery"},
		{"negative maxTokenAge", []Credential{{Issuer: k8sIssuer, Subject: subject, JWKSFile: path, MaxTokenAge: -time.Second}}, "negative"},
		{"missing jwksFile", []Credential{{Issuer: k8sIssuer, Subject: subject, JWKSFile: path + ".missing"}}, "no such file"},
		{"jwksFile without keys", []Credential{{Issuer: k8sIssuer, Subject: subject, JWKSFile: writeFile(t, "empty.json", []byte(`{"keys":[]}`))}}, "no RS256 or ES256"},
		{"bad caFile", []Credential{{Issuer: k8sIssuer, Subject: subject, JWKSURL: "https://k8s.example.com/jwks", CAFile: path}}, "PEM"},
		{"duplicate", []Credential{
			{Issuer: k8sIssuer, Subject: subject, JWKSFile: path},
			{Issuer: k8sIssuer, Subject: subject, JWKSFile: path},
		}, "duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(Config{Audience: dexIssuer, Clients: map[string]Client{clientID: {Label: "staticClients[0]", Credentials: tc.creds}}})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("New: %v, want an error with %q", err, tc.want)
			}
		})
	}
}

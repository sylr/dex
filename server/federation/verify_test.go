package federation

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func TestFetchOutlivesCanceledRequest(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	release := make(chan struct{})
	srv.beforeKeys.Store(func() { <-release })
	v := newVerifier(t, &clock{now: epoch}, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})

	// A request that gives up stops waiting at once.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := v.VerifyClientAssertion(ctx, clientID, s.sign(t, srv.claims(epoch))); !errors.Is(err, context.Canceled) {
		t.Errorf("VerifyClientAssertion with a canceled context: %v", err)
	}
	// The fetch it started goes on and serves the next request.
	close(release)
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(epoch))); err != nil {
		t.Errorf("VerifyClientAssertion: %v", err)
	}
	if got := srv.jwksFetchs.Load(); got != 1 {
		t.Errorf("keys fetched %d times, want 1", got)
	}
}

// TestEmptyKeySetRevokes checks that an issuer that withdraws all its keys
// revokes them at the next fetch, rather than looking unreachable.
func TestEmptyKeySetRevokes(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(epoch))); err != nil {
		t.Fatal(err)
	}
	srv.keys.Store([]byte(`{"keys":[]}`))
	now.advance(keysMaxAge)
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(now.Now()))); err == nil {
		t.Error("token accepted after the issuer withdrew its keys")
	}
}

// TestStalledFetchDoesNotBlock checks that a fetch for an unknown key ID does
// not delay tokens the cached keys verify.
func TestStalledFetchDoesNotBlock(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(epoch))); err != nil {
		t.Fatal(err)
	}

	stalled, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	srv.beforeKeys.Store(func() {
		once.Do(func() { close(stalled) })
		<-release
	})
	now.advance(minFetchInterval)
	unknownToken := newRSASigner(t, "unknown").sign(t, srv.claims(now.Now()))
	knownToken := s.sign(t, srv.claims(now.Now()))

	var worker sync.WaitGroup
	worker.Go(func() { v.VerifyClientAssertion(context.Background(), clientID, unknownToken) })
	t.Cleanup(func() {
		close(release)
		worker.Wait()
	})
	select {
	case <-stalled:
	case <-time.After(5 * time.Second):
		t.Fatal("the unknown key ID did not start a fetch")
	}

	done := make(chan error, 1)
	go func() { done <- v.VerifyClientAssertion(t.Context(), clientID, knownToken) }()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("VerifyClientAssertion: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a token of a known key waited for a stalled fetch")
	}
}

func TestKeysRefreshedAhead(t *testing.T) {
	first := newRSASigner(t, "first")
	srv := newIssuerServer(t, first)
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	if err := v.VerifyClientAssertion(t.Context(), clientID, first.sign(t, srv.claims(epoch))); err != nil {
		t.Fatal(err)
	}
	keys := v.clients[clientID][0].keys
	before := keys.published()
	now.advance(keysRefreshAhead)
	if err := v.VerifyClientAssertion(t.Context(), clientID, first.sign(t, srv.claims(now.Now()))); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for keys.published() == before {
		if time.Now().After(deadline) {
			t.Fatal("keys not fetched again in the background")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestConcurrentRotation checks that a token verified by keys another request
// installed is accepted.
func TestConcurrentRotation(t *testing.T) {
	first, second := newRSASigner(t, "first"), newRSASigner(t, "second")
	srv := newIssuerServer(t, first)
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	if err := v.VerifyClientAssertion(t.Context(), clientID, first.sign(t, srv.claims(epoch))); err != nil {
		t.Fatal(err)
	}
	srv.keys.Store(jwks(t, first, second))
	now.advance(minFetchInterval)
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Go(func() {
			errs[i] = v.VerifyClientAssertion(t.Context(), clientID, second.sign(t, srv.claims(now.Now())))
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("request %d: %v", i, err)
		}
	}
	if got := srv.jwksFetchs.Load(); got != 2 {
		t.Errorf("keys fetched %d times, want 2", got)
	}
}

func TestDiscoveredKeysOnTheIssuersHost(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	srv.jwksURI.Store("https://keys.example.com/openid/v1/jwks")
	v := newVerifier(t, &clock{now: epoch}, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(epoch)))
	if err == nil || !strings.Contains(err.Error(), "not on the issuer's host") {
		t.Errorf("VerifyClientAssertion: %v, want a refusal of the jwks_uri", err)
	}
}

func TestSameOrigin(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{
		{"https://k8s.example.com", "https://k8s.example.com/openid/v1/jwks", true},
		{"https://k8s.example.com", "https://K8S.Example.COM/jwks", true},
		{"https://k8s.example.com", "https://k8s.example.com:443/jwks", true},
		{"HTTPS://k8s.example.com", "https://k8s.example.com/jwks", true},
		{"https://[::1]:8443", "https://[0:0:0:0:0:0:0:1]:8443/jwks", true},
		{"https://k8s.example.com", "https://k8s.example.com:8443/jwks", false},
		{"https://k8s.example.com", "http://k8s.example.com/jwks", false},
		{"https://k8s.example.com", "https://keys.example.com/jwks", false},
		{"https://k8s.example.com", "https://k8s.example.com.evil.com/jwks", false},
		{"https://127.0.0.1", "https://localhost/jwks", false},
		{"https://[fe80::1%25eth0]", "https://[fe80::1%25ETH0]/jwks", false},
		// U+212A KELVIN SIGN folds to k.
		{"https://k8s.example.com", "https://\u212a8s.example.com/jwks", false},
	} {
		if got := sameOrigin(tc.a, tc.b); got != tc.same {
			t.Errorf("sameOrigin(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.same)
		}
	}
}

func TestParseJWKSFiltersKeys(t *testing.T) {
	good := newRSASigner(t, "good")
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	ec := newECSigner(t, "ec")
	marshal := func(k jose.JSONWebKey, extra map[string]any) json.RawMessage {
		data, err := k.MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		json.Unmarshal(data, &m)
		for name, value := range extra {
			m[name] = value
		}
		data, _ = json.Marshal(m)
		return data
	}
	set, _ := json.Marshal(map[string][]json.RawMessage{"keys": {
		marshal(good.jwk(), nil),
		marshal(jose.JSONWebKey{Key: good.key.Public(), KeyID: "encrypt-only"}, map[string]any{"key_ops": []string{"encrypt"}}),
		marshal(jose.JSONWebKey{Key: good.key.Public(), KeyID: "verify-op"}, map[string]any{"key_ops": []string{"verify"}}),
		marshal(jose.JSONWebKey{Key: good.key.Public(), KeyID: "enc", Use: "enc"}, nil),
		marshal(jose.JSONWebKey{Key: good.key.Public(), KeyID: "ps256", Algorithm: "PS256"}, nil),
		marshal(jose.JSONWebKey{Key: &small.PublicKey, KeyID: "small"}, nil),
		marshal(jose.JSONWebKey{Key: good.key, KeyID: "private"}, nil),
		marshal(ec.jwk(), nil),
		json.RawMessage(`{"kty":"unknown","kid":"unknown"}`),
	}})
	keys, err := parseJWKS(set)
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(keys))
	for _, k := range keys {
		got = append(got, k.KeyID)
	}
	if want := []string{"good", "verify-op", "ec"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("kept keys %v, want %v", got, want)
	}
	if _, err := parseJWKS([]byte(`{}`)); err == nil {
		t.Error("JWKS without keys member accepted")
	}
}

func TestJWKSFileMustBeRegular(t *testing.T) {
	_, err := New(Config{Audience: dexIssuer, Clients: map[string]Client{clientID: {Credentials: []Credential{
		{Issuer: k8sIssuer, Subject: subject, JWKSFile: t.TempDir()},
	}}}})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("New: %v, want a refusal of a directory", err)
	}
}

// TestClaimNamesAreExact checks that claims are read by their exact names.
func TestClaimNamesAreExact(t *testing.T) {
	s := newRSASigner(t, "rsa")
	v := newVerifier(t, &clock{now: epoch}, Credential{
		Issuer: k8sIssuer, Subject: subject, ServiceAccountUID: saUID,
		JWKSFile: writeFile(t, "jwks.json", jwks(t, s)),
	})
	for _, tc := range []struct {
		name   string
		change func(map[string]any)
		ok     bool
	}{
		{"custom AUD claim", func(c map[string]any) { c["AUD"] = "https://api.example.com" }, true},
		{"aud only as Aud", func(c map[string]any) { c["Aud"] = c["aud"]; delete(c, "aud") }, false},
		{"exp only as EXP", func(c map[string]any) { c["EXP"] = c["exp"]; delete(c, "exp") }, false},
		{"UID only as Uid", func(c map[string]any) {
			c["kubernetes.io"] = map[string]any{"serviceaccount": map[string]any{"Uid": saUID}}
		}, false},
		{"quoted exp", func(c map[string]any) { c["exp"] = "9999999999" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := claimsAt(epoch)
			tc.change(c)
			err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, c))
			if (err == nil) != tc.ok {
				t.Errorf("VerifyClientAssertion: %v, want success %v", err, tc.ok)
			}
		})
	}
}

func TestLargeAssertionRefused(t *testing.T) {
	s := newRSASigner(t, "rsa")
	v := newVerifier(t, &clock{now: epoch}, Credential{Issuer: k8sIssuer, Subject: subject, JWKSFile: writeFile(t, "jwks.json", jwks(t, s))})
	c := claimsAt(epoch)
	c["padding"] = strings.Repeat("x", maxAssertionSize)
	err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, c))
	if err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("VerifyClientAssertion: %v, want a size refusal", err)
	}
}

func TestErrorsDoNotLeak(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	v := newVerifier(t, &clock{now: epoch}, Credential{
		Issuer: k8sIssuer, Subject: subject,
		JWKSURL: srv.URL + "/missing?token=query-secret", CAFile: srv.caFile,
	})
	err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, claimsAt(epoch)))
	if err == nil || strings.Contains(err.Error(), "query-secret") {
		t.Errorf("VerifyClientAssertion: %v, want an error without the URL's query", err)
	}

	// Unverified claims are quoted shortened.
	c := claimsAt(epoch)
	c["sub"] = strings.Repeat("s", 1000)
	err = v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, c))
	if err == nil || len(err.Error()) > 500 {
		t.Errorf("VerifyClientAssertion: error of %d bytes, want it short", len(err.Error()))
	}

	// The label names the client in startup errors, not its ID.
	_, err = New(Config{Audience: dexIssuer, Clients: map[string]Client{"id-from-env": {
		Label:       "staticClients[0]",
		Credentials: []Credential{{Issuer: k8sIssuer, Subject: subject, JWKSFile: "/nonexistent"}},
	}}})
	if err == nil || strings.Contains(err.Error(), "id-from-env") || !strings.Contains(err.Error(), "staticClients[0]") {
		t.Errorf("New: %v, want the label and not the ID", err)
	}
}

// TestClientsAreIsolated checks that two clients trusting the same issuer and
// subject, with keys of the same ID, accept only their own cluster's tokens.
func TestClientsAreIsolated(t *testing.T) {
	east, west := newRSASigner(t, "k"), newRSASigner(t, "k")
	eastToken, westToken := claimsAt(epoch), claimsAt(epoch)
	eastToken["kubernetes.io"] = map[string]any{"serviceaccount": map[string]any{"uid": "east-uid"}}
	westToken["kubernetes.io"] = map[string]any{"serviceaccount": map[string]any{"uid": "west-uid"}}
	v, err := New(Config{Audience: dexIssuer, Now: (&clock{now: epoch}).Now, Clients: map[string]Client{
		"east": {Credentials: []Credential{{Issuer: k8sIssuer, Subject: subject, ServiceAccountUID: "east-uid", JWKSFile: writeFile(t, "east.json", jwks(t, east))}}},
		"west": {Credentials: []Credential{{Issuer: k8sIssuer, Subject: subject, ServiceAccountUID: "west-uid", JWKSFile: writeFile(t, "west.json", jwks(t, west))}}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		client string
		token  string
		ok     bool
	}{
		{"east", east.sign(t, eastToken), true},
		{"west", west.sign(t, westToken), true},
		{"east", west.sign(t, westToken), false},
		{"west", east.sign(t, eastToken), false},
		// A token signed by the right cluster for the other UID.
		{"east", east.sign(t, westToken), false},
	} {
		if err := v.VerifyClientAssertion(t.Context(), tc.client, tc.token); (err == nil) != tc.ok {
			t.Errorf("client %s: %v, want success %v", tc.client, err, tc.ok)
		}
	}
}

func TestMaxTokenAgeBounds(t *testing.T) {
	path := writeFile(t, "jwks.json", jwks(t, newRSASigner(t, "rsa")))
	for _, age := range []time.Duration{maxMaxTokenAge + time.Second, time.Duration(1<<63 - 1)} {
		err := Credential{Issuer: k8sIssuer, Subject: subject, JWKSFile: path, MaxTokenAge: age}.Validate()
		if err == nil {
			t.Errorf("Validate accepted maxTokenAge %s", age)
		}
	}
}

// TestTimeBoundaries checks the clock skew at each limit.
func TestTimeBoundaries(t *testing.T) {
	s := newRSASigner(t, "rsa")
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: k8sIssuer, Subject: subject, JWKSFile: writeFile(t, "jwks.json", jwks(t, s)), MaxTokenAge: time.Hour})
	for _, tc := range []struct {
		name string
		iat  time.Time
		exp  time.Time
		ok   bool
	}{
		{"exp just within skew", epoch.Add(-time.Hour), epoch.Add(-clockSkew + time.Second), true},
		{"exp at skew", epoch.Add(-time.Hour), epoch.Add(-clockSkew), false},
		{"iat just within skew", epoch.Add(clockSkew), epoch.Add(time.Hour), true},
		{"iat past skew", epoch.Add(clockSkew + time.Second), epoch.Add(time.Hour), false},
		{"age at the limit", epoch.Add(-time.Hour - clockSkew), epoch.Add(time.Hour), true},
		{"age past the limit", epoch.Add(-time.Hour - clockSkew - time.Second), epoch.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := claimsAt(tc.iat)
			c["exp"], c["nbf"] = tc.exp.Unix(), tc.iat.Unix()
			if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, c)); (err == nil) != tc.ok {
				t.Errorf("VerifyClientAssertion: %v, want success %v", err, tc.ok)
			}
		})
	}
}

func TestParseJWKSIsExact(t *testing.T) {
	s := newRSASigner(t, "rsa")
	pub, err := json.Marshal(s.jwk())
	if err != nil {
		t.Fatal(err)
	}
	with := func(extra string) string {
		return `{"keys":[` + strings.TrimSuffix(string(pub), "}") + "," + extra + `}]}`
	}
	for _, tc := range []struct {
		name string
		set  string
		kept int
		ok   bool
	}{
		{"null key_ops", with(`"key_ops":null`), 0, true},
		{"key_ops not an array", with(`"key_ops":"verify"`), 0, true},
		{"Key_ops does not stand for key_ops", with(`"key_ops":["encrypt"],"Key_ops":["verify"]`), 0, true},
		{"USE does not stand for use", with(`"use":"enc","USE":"sig"`), 0, true},
		{"private member", with(`"d":"AQAB"`), 0, true},
		{"alg not fitting the key", strings.Replace(string(pub), `"alg":"RS256"`, `"alg":"ES256"`, 1), 0, true},
		{"Keys does not stand for keys", `{"Keys":` + strings.TrimPrefix(with(`"x5t":"x"`), `{"keys":`), 0, false},
		{"null keys", `{"keys":null}`, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			set := tc.set
			if !strings.HasPrefix(set, `{"keys"`) && !strings.HasPrefix(set, `{"Keys"`) {
				set = `{"keys":[` + set + `]}`
			}
			keys, err := parseJWKS([]byte(set))
			if (err == nil) != tc.ok {
				t.Fatalf("parseJWKS: %v, want success %v", err, tc.ok)
			}
			if len(keys) != tc.kept {
				t.Errorf("kept %d keys, want %d", len(keys), tc.kept)
			}
		})
	}
}

func TestNullNotBefore(t *testing.T) {
	s := newRSASigner(t, "rsa")
	v := newVerifier(t, &clock{now: epoch}, Credential{Issuer: k8sIssuer, Subject: subject, JWKSFile: writeFile(t, "jwks.json", jwks(t, s))})
	c := claimsAt(epoch)
	c["nbf"] = nil
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, c)); err == nil {
		t.Error("token with a null nbf accepted")
	}
}

func TestCanceledRequestReportsCancellation(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	if err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(epoch))); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	srv.beforeKeys.Store(func() { <-release })
	t.Cleanup(func() { close(release) })
	now.advance(minFetchInterval)

	// An unknown key ID waits for a fetch; the request gives up.
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	err := v.VerifyClientAssertion(ctx, clientID, newRSASigner(t, "unknown").sign(t, srv.claims(now.Now())))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("VerifyClientAssertion: %v, want the context's error", err)
	}
}

func TestFetchErrorsAreGeneric(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/bad-redirect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example.com/%zz?token=location-secret")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/teapot", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusTeapot)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	for _, path := range []string{"/bad-redirect", "/teapot"} {
		_, err := get(t.Context(), srv.Client(), srv.URL+path+"?token=query-secret")
		if err == nil {
			t.Fatalf("GET %s succeeded", path)
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("GET %s: %v quotes a secret", path, err)
		}
	}
}

// TestStalledSourceDoesNotDelayOthers checks that a credential whose keys
// cannot be fetched does not delay another credential with the same issuer and
// subject whose keys are held.
func TestStalledSourceDoesNotDelayOthers(t *testing.T) {
	stalledSigner, west := newRSASigner(t, "east"), newRSASigner(t, "west")
	srv := newIssuerServer(t, stalledSigner)
	release := make(chan struct{})
	srv.beforeKeys.Store(func() { <-release })
	t.Cleanup(func() { close(release) })

	v := newVerifier(t, &clock{now: epoch},
		Credential{Issuer: k8sIssuer, Subject: subject, JWKSURL: srv.URL + "/openid/v1/jwks", CAFile: srv.caFile},
		Credential{Issuer: k8sIssuer, Subject: subject, JWKSFile: writeFile(t, "west.json", jwks(t, west))},
	)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := v.VerifyClientAssertion(ctx, clientID, west.sign(t, claimsAt(epoch))); err != nil {
		t.Errorf("token of the reachable cluster: %v", err)
	}
}

// TestUnavailableKeys checks that keys that cannot be had are reported as
// unavailable, not as a refused token.
func TestUnavailableKeys(t *testing.T) {
	s := newRSASigner(t, "rsa")
	srv := newIssuerServer(t, s)
	srv.Close()
	v := newVerifier(t, &clock{now: epoch}, Credential{Issuer: k8sIssuer, Subject: subject, JWKSURL: srv.URL + "/openid/v1/jwks", CAFile: srv.caFile})
	err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, claimsAt(epoch)))
	var unavailable interface{ Unavailable() bool }
	if !errors.As(err, &unavailable) || !unavailable.Unavailable() {
		t.Errorf("error %v is not reported as unavailable", err)
	}

	// A token the keys refuse is not.
	file := newVerifier(t, &clock{now: epoch}, Credential{Issuer: k8sIssuer, Subject: subject, JWKSFile: writeFile(t, "jwks.json", jwks(t, s))})
	err = file.VerifyClientAssertion(t.Context(), clientID, newRSASigner(t, "rsa").sign(t, claimsAt(epoch)))
	if err == nil || errors.As(err, &unavailable) {
		t.Errorf("refused token reported as %v", err)
	}
}

func TestUnavailableKeysDuringRotation(t *testing.T) {
	before, after := newECSigner(t, "before"), newECSigner(t, "after")
	srv := newIssuerServer(t, before)
	now := &clock{now: epoch}
	v := newVerifier(t, now, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	verify := func(s *signer) error {
		return v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(now.Now())))
	}
	if err := verify(before); err != nil {
		t.Fatal(err)
	}
	now.advance(minFetchInterval)
	srv.Close()
	// Both the failed refresh and an immediate retry during backoff are
	// inconclusive for the new key. The cached key still works.
	for range 2 {
		err := verify(after)
		var unavailable interface{ Unavailable() bool }
		if !errors.As(err, &unavailable) || !unavailable.Unavailable() {
			t.Errorf("expected unavailable after failed refresh, got %v", err)
		}
		if err := verify(before); err != nil {
			t.Errorf("cached key: %v", err)
		}
		if err := verify(newECSigner(t, "before")); err == nil || errors.As(err, &unavailable) {
			t.Errorf("invalid signature with known key ID: %v", err)
		}
	}
}

package federation

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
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
	defer close(release)
	now.advance(minFetchInterval)
	unknown := newRSASigner(t, "unknown")
	go v.VerifyClientAssertion(context.Background(), clientID, unknown.sign(t, srv.claims(now.Now())))
	<-stalled

	done := make(chan error, 1)
	go func() { done <- v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(now.Now()))) }()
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
	now.advance(keysRefreshAhead)
	if err := v.VerifyClientAssertion(t.Context(), clientID, first.sign(t, srv.claims(now.Now()))); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for srv.jwksFetchs.Load() < 2 {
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
	srv.jwksURI.Store(strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/openid/v1/jwks")
	v := newVerifier(t, &clock{now: epoch}, Credential{Issuer: srv.URL, Subject: subject, CAFile: srv.caFile})
	err := v.VerifyClientAssertion(t.Context(), clientID, s.sign(t, srv.claims(epoch)))
	if err == nil || !strings.Contains(err.Error(), "not on the issuer's host") {
		t.Errorf("VerifyClientAssertion: %v, want a refusal of the jwks_uri", err)
	}
	if got := srv.jwksFetchs.Load(); got != 0 {
		t.Errorf("jwks_uri on another host fetched %d times", got)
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

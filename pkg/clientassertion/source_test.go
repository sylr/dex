package clientassertion

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

var epoch = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// setClock makes the source of a client returned by NewHTTPClient read the
// time from a fake clock starting at epoch.
func setClock(client *http.Client) *fakeClock {
	clock := &fakeClock{now: epoch}
	client.Transport.(*transport).source.now = clock.Now
	return clock
}

func newTestSource(t *testing.T, content string) (*source, string, *fakeClock) {
	t.Helper()
	path := writeAssertion(t, content)
	clock := &fakeClock{now: epoch}
	s := newSource(path)
	s.now = clock.Now
	return s, path, clock
}

// jwt returns an unsigned JWT with the given claims; only the payload matters.
func jwt(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

func rewrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustAssertion(t *testing.T, s *source) string {
	t.Helper()
	got, err := s.Assertion()
	if err != nil {
		t.Fatalf("Assertion: %v", err)
	}
	return got
}

func TestSourceRereadsAtRotation(t *testing.T) {
	// A 10-minute projected token: the kubelet replaces it after 8 minutes.
	first := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(10 * time.Minute).Unix()})
	second := jwt(t, map[string]any{"iat": epoch.Add(8 * time.Minute).Unix(), "exp": epoch.Add(18 * time.Minute).Unix()})
	s, path, clock := newTestSource(t, first)

	if got := mustAssertion(t, s); got != first {
		t.Fatalf("first read = %q", got)
	}
	rewrite(t, path, second)

	clock.advance(8*time.Minute - time.Second)
	if got := mustAssertion(t, s); got != first {
		t.Error("file read again before 80% of the token's lifetime")
	}
	clock.advance(time.Second)
	if got := mustAssertion(t, s); got != second {
		t.Error("file not read again at 80% of the token's lifetime")
	}
}

func TestSourceCacheIsCapped(t *testing.T) {
	// kube-apiserver can extend a projected token's expiry to a year.
	first := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(365 * 24 * time.Hour).Unix()})
	s, path, clock := newTestSource(t, first)
	mustAssertion(t, s)
	rewrite(t, path, "second")

	clock.advance(maxCacheTime - time.Second)
	if got := mustAssertion(t, s); got != first {
		t.Error("file read again before maxCacheTime")
	}
	clock.advance(time.Second)
	if got := mustAssertion(t, s); got != "second" {
		t.Error("file not read again after maxCacheTime")
	}
}

func TestSourceUnknownLifetime(t *testing.T) {
	for name, content := range map[string]string{
		"not a JWT":       "opaque-token",
		"no exp":          jwt(t, map[string]any{"iat": epoch.Unix()}),
		"bad payload":     "a.!!!.c",
		"exp not numeric": jwt(t, map[string]any{"exp": "soon"}),
		"exp overflowing": jwt(t, map[string]any{"exp": 1e300}),
	} {
		t.Run(name, func(t *testing.T) {
			s, path, clock := newTestSource(t, content)
			mustAssertion(t, s)
			rewrite(t, path, "second")

			clock.advance(unknownLifetimeCacheTime - time.Second)
			if got := mustAssertion(t, s); got != content {
				t.Error("file read again before unknownLifetimeCacheTime")
			}
			clock.advance(time.Second)
			if got := mustAssertion(t, s); got != "second" {
				t.Error("file not read again after unknownLifetimeCacheTime")
			}
		})
	}
}

func TestSourceLifetimeWithoutIat(t *testing.T) {
	// Without iat the lifetime is counted from the read: 80% of 10 minutes.
	first := jwt(t, map[string]any{"exp": epoch.Add(10 * time.Minute).Unix()})
	s, path, clock := newTestSource(t, first)
	mustAssertion(t, s)
	rewrite(t, path, "second")

	clock.advance(8*time.Minute - time.Second)
	if got := mustAssertion(t, s); got != first {
		t.Error("file read again early")
	}
	clock.advance(time.Second)
	if got := mustAssertion(t, s); got != "second" {
		t.Error("file not read again at 80% of the remaining lifetime")
	}
}

func TestSourceWaitsForTheFileToBeReplaced(t *testing.T) {
	first := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(10 * time.Minute).Unix()})
	s, path, clock := newTestSource(t, first)
	mustAssertion(t, s)

	// Due, but the kubelet has not written the new token yet.
	clock.advance(8 * time.Minute)
	if got := mustAssertion(t, s); got != first {
		t.Fatalf("got %q", got)
	}
	rewrite(t, path, "second")
	clock.advance(minRereadInterval - time.Second)
	if got := mustAssertion(t, s); got != first {
		t.Error("file read again within minRereadInterval")
	}
	clock.advance(time.Second)
	if got := mustAssertion(t, s); got != "second" {
		t.Error("file not read again after minRereadInterval")
	}
}

func TestSourceInvalidate(t *testing.T) {
	first := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(time.Hour).Unix()})
	s, path, clock := newTestSource(t, first)
	mustAssertion(t, s)
	rewrite(t, path, "second")

	s.invalidate()
	if got := mustAssertion(t, s); got != first {
		t.Error("file read again within minRereadInterval of the last read")
	}
	clock.advance(minRereadInterval)
	if got := mustAssertion(t, s); got != "second" {
		t.Error("file not read again after invalidate")
	}
}

func TestSourceRefusesExpiredAssertion(t *testing.T) {
	expired := jwt(t, map[string]any{"iat": epoch.Add(-time.Hour).Unix(), "exp": epoch.Add(-time.Minute).Unix()})
	s, _, _ := newTestSource(t, expired)
	_, err := s.Assertion()
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("Assertion of an expired token: %v, want an expiry error", err)
	}

	// A cached token that expires before the file is read again is not sent
	// either.
	short := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(5 * time.Second).Unix()})
	s, _, clock := newTestSource(t, short)
	mustAssertion(t, s)
	clock.advance(5 * time.Second)
	if _, err := s.Assertion(); err == nil {
		t.Error("expired cached token sent")
	}
}

func TestTransportInvalidatesOnRefusal(t *testing.T) {
	status := http.StatusBadRequest
	srv, reqs := newServer(t, func(w http.ResponseWriter, r *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write([]byte(`{"error":"invalid_client"}`))
		return true
	})
	path := writeAssertion(t, jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(time.Hour).Unix()}))
	client, err := NewHTTPClient(srv.Client(), srv.URL+"/token", path)
	if err != nil {
		t.Fatal(err)
	}
	clock := setClock(client)

	post := func() {
		resp, err := client.Post(srv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader("grant_type=x"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	post()
	rewrite(t, path, "replaced")
	clock.advance(minRereadInterval)
	post()

	if got := (*reqs)[1].form.Get("client_assertion"); got != "replaced" {
		t.Errorf("after a refusal the next request sent %q, want the replaced token", got)
	}
}

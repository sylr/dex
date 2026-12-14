package clientassertion

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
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

// rawJWT returns an unsigned JWT with a raw JSON payload.
func rawJWT(payload string) string {
	return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(payload)) + ".c2ln"
}

func rewrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustAssertion(t *testing.T, s *source) string {
	t.Helper()
	got, _, err := s.Assertion()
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
		"exp too large":   jwt(t, map[string]any{"exp": 1e300}),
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

func TestSourceNumericDates(t *testing.T) {
	for name, tc := range map[string]struct {
		payload string
		expired bool
	}{
		// Beyond what time.Duration holds in nanoseconds: still far future.
		"exp past int64 nanoseconds": {`{"exp":9223372037}`, false},
		"exp 1e10":                   {`{"exp":10000000000}`, false},
		"fractional exp":             {`{"exp":` + jsonNumber(epoch.Add(time.Hour)) + `.5}`, false},
		"exp zero":                   {`{"exp":0}`, true},
		"negative exp":               {`{"exp":-1}`, true},
		// A malformed iat must not hide a valid exp.
		"malformed iat, past exp": {`{"iat":"unknown","exp":` + jsonNumber(epoch.Add(-time.Minute)) + `}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := newTestSource(t, rawJWT(tc.payload))
			_, _, err := s.Assertion()
			if tc.expired && (err == nil || !strings.Contains(err.Error(), "expired")) {
				t.Errorf("Assertion: %v, want an expiry error", err)
			}
			if !tc.expired && err != nil {
				t.Errorf("Assertion: %v", err)
			}
		})
	}
}

// jsonNumber formats t as a NumericDate.
func jsonNumber(t time.Time) string {
	return strconv.FormatInt(t.Unix(), 10)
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

func TestSourceRecoversFromExpiredToken(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"without iat":    {"exp": epoch.Add(-time.Minute).Unix()},
		"iat after exp":  {"iat": epoch.Unix(), "exp": epoch.Add(-time.Minute).Unix()},
		"expired normal": {"iat": epoch.Add(-time.Hour).Unix(), "exp": epoch.Add(-time.Minute).Unix()},
	} {
		t.Run(name, func(t *testing.T) {
			s, path, clock := newTestSource(t, jwt(t, claims))
			if _, _, err := s.Assertion(); err == nil || !strings.Contains(err.Error(), "expired") {
				t.Fatalf("Assertion: %v, want an expiry error", err)
			}
			fresh := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(time.Hour).Unix()})
			rewrite(t, path, fresh)

			clock.advance(minRereadInterval - time.Second)
			if _, _, err := s.Assertion(); err == nil {
				t.Error("file read again within minRereadInterval")
			}
			clock.advance(time.Second)
			if got := mustAssertion(t, s); got != fresh {
				t.Error("replacement not picked up after minRereadInterval")
			}
		})
	}
}

func TestSourceExpiresWhileCached(t *testing.T) {
	short := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(5 * time.Second).Unix()})
	s, _, clock := newTestSource(t, short)
	mustAssertion(t, s)
	clock.advance(5 * time.Second)
	if _, _, err := s.Assertion(); err == nil {
		t.Error("expired cached token returned")
	}
}

func TestSourceFailedReadsAreRateLimited(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	clock := &fakeClock{now: epoch}
	s := newSource(path)
	s.now = clock.Now

	if _, _, err := s.Assertion(); err == nil {
		t.Fatal("Assertion of a missing file succeeded")
	}
	rewrite(t, path, "jwt")
	clock.advance(minRereadInterval - time.Second)
	if _, _, err := s.Assertion(); err == nil {
		t.Error("file read again within minRereadInterval of a failed read")
	}
	clock.advance(time.Second)
	if got := mustAssertion(t, s); got != "jwt" {
		t.Errorf("got %q after the file appeared", got)
	}
}

func TestSourceKeepsValidTokenWhenReadFails(t *testing.T) {
	first := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(time.Hour).Unix()})
	s, path, clock := newTestSource(t, first)
	mustAssertion(t, s)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	clock.advance(maxCacheTime)
	if got := mustAssertion(t, s); got != first {
		t.Errorf("got %q, want the cached token while the file is missing", got)
	}
	// Only for staleGrace after it was due, even with a far exp.
	clock.advance(staleGrace)
	if _, _, err := s.Assertion(); err == nil {
		t.Error("cached token sent past staleGrace while the file is missing")
	}
}

func TestSourceUnknownLifetimeIsNotKeptForever(t *testing.T) {
	// An opaque token has no exp to bound its reuse.
	s, path, clock := newTestSource(t, "opaque-token")
	mustAssertion(t, s)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	clock.advance(unknownLifetimeCacheTime + staleGrace)
	if _, _, err := s.Assertion(); err == nil {
		t.Error("opaque token sent past staleGrace while the file is missing")
	}
}

func TestSourceRefusedTokenIsNotKept(t *testing.T) {
	first := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(time.Hour).Unix()})
	s, path, clock := newTestSource(t, first)
	_, generation, err := s.Assertion()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	s.invalidate(generation)
	clock.advance(minRereadInterval)
	if _, _, err := s.Assertion(); err == nil {
		t.Error("refused token sent again while the file cannot be read")
	}
	// Once the file is back, its token is used.
	rewrite(t, path, "second")
	clock.advance(minRereadInterval)
	if got := mustAssertion(t, s); got != "second" {
		t.Errorf("got %q after the file came back", got)
	}
}

func TestReadFileRefusesNonRegularFiles(t *testing.T) {
	if _, err := ReadFile(t.TempDir()); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("ReadFile of a directory: %v", err)
	}
	big := writeAssertion(t, strings.Repeat("x", maxAssertionFileSize+1))
	if _, err := ReadFile(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("ReadFile of a large file: %v", err)
	}
}

func TestInsecureTransportRefused(t *testing.T) {
	base := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // The case under test.
	if _, err := NewHTTPClient(base, "https://idp.example.com/token", writeAssertion(t, "jwt")); err == nil {
		t.Error("NewHTTPClient accepted a transport that does not verify certificates")
	}
}

func TestErrorCode(t *testing.T) {
	for _, tc := range []struct {
		contentType, body, want string
	}{
		{"application/json", `{"error":"invalid_client"}`, "invalid_client"},
		{"application/json; charset=utf-8", `{"error":"invalid_grant","error_description":"x"}`, "invalid_grant"},
		{"application/x-www-form-urlencoded", `error=invalid_client&error_description=x`, "invalid_client"},
		{"text/plain", `error=invalid_client`, "invalid_client"},
		{"application/json", `{"error":"not a code"}`, "server_error"},
		{"application/json", `{"error":"` + strings.Repeat("a", 65) + `"}`, "server_error"},
		{"text/html", `<html>`, ""},
	} {
		if got := errorCode(tc.contentType, []byte(tc.body)); got != tc.want {
			t.Errorf("errorCode(%q, %q) = %q, want %q", tc.contentType, tc.body, got, tc.want)
		}
	}
}

func TestSourceInvalidate(t *testing.T) {
	first := jwt(t, map[string]any{"iat": epoch.Unix(), "exp": epoch.Add(time.Hour).Unix()})
	s, path, clock := newTestSource(t, first)
	_, generation, err := s.Assertion()
	if err != nil {
		t.Fatal(err)
	}
	rewrite(t, path, "second")

	s.invalidate(generation)
	if got := mustAssertion(t, s); got != first {
		t.Error("file read again within minRereadInterval of the last read")
	}
	clock.advance(minRereadInterval)
	if got := mustAssertion(t, s); got != "second" {
		t.Error("file not read again after invalidate")
	}

	// A refusal of the first assertion arriving late says nothing about the
	// second one.
	rewrite(t, path, "third")
	s.invalidate(generation)
	clock.advance(minRereadInterval)
	if got := mustAssertion(t, s); got != "second" {
		t.Error("a stale refusal made the file be read again")
	}
}

// TestSourceFollowsKubeletSwap verifies that a read follows the kubelet's
// atomic update of a projected volume: the file is a symlink through ..data,
// itself a symlink swapped to a new directory.
func TestSourceFollowsKubeletSwap(t *testing.T) {
	dir := t.TempDir()
	writeVersion := func(name, content string) {
		t.Helper()
		if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
			t.Fatal(err)
		}
		rewrite(t, filepath.Join(dir, name, "token"), content)
	}
	swap := func(name string) {
		t.Helper()
		tmp := filepath.Join(dir, "..data_tmp")
		if err := os.Symlink(name, tmp); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	}
	writeVersion("..v1", "first")
	swap("..v1")
	if err := os.Symlink(filepath.Join("..data", "token"), filepath.Join(dir, "token")); err != nil {
		t.Fatal(err)
	}

	clock := &fakeClock{now: epoch}
	s := newSource(filepath.Join(dir, "token"))
	s.now = clock.Now
	if got := mustAssertion(t, s); got != "first" {
		t.Fatalf("got %q", got)
	}
	writeVersion("..v2", "second")
	swap("..v2")
	clock.advance(unknownLifetimeCacheTime)
	if got := mustAssertion(t, s); got != "second" {
		t.Errorf("got %q after the swap, want the new token", got)
	}
}

func TestTransportInvalidatesOnRefusal(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		reread bool
	}{
		{"401", http.StatusUnauthorized, `{"error":"invalid_client"}`, true},
		{"401 without body", http.StatusUnauthorized, ``, true},
		{"200 invalid_client", http.StatusOK, `{"error":"invalid_client"}`, true},
		{"400 invalid_client", http.StatusBadRequest, `{"error":"invalid_client"}`, true},
		{"400 invalid_grant", http.StatusBadRequest, `{"error":"invalid_grant"}`, false},
		{"400 without body", http.StatusBadRequest, ``, false},
		{"500", http.StatusInternalServerError, ``, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, reqs := newServer(t, func(w http.ResponseWriter, r *http.Request) bool {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				w.Write([]byte(tc.body))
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

			got := (*reqs)[1].form.Get("client_assertion") == "replaced"
			if got != tc.reread {
				t.Errorf("file read again after the response: %v, want %v", got, tc.reread)
			}
		})
	}
}

func TestTransportSendsNothingWithExpiredToken(t *testing.T) {
	for name, payload := range map[string]string{
		"exp zero":                `{"exp":0}`,
		"negative exp":            `{"exp":-1}`,
		"malformed iat, past exp": `{"iat":"unknown","exp":1}`,
	} {
		t.Run(name, func(t *testing.T) {
			srv, reqs := newServer(t, nil)
			client, err := NewHTTPClient(srv.Client(), srv.URL+"/token", writeAssertion(t, rawJWT(payload)))
			if err != nil {
				t.Fatal(err)
			}
			setClock(client)
			resp, err := client.Post(srv.URL+"/token", "application/x-www-form-urlencoded", strings.NewReader("grant_type=x"))
			if err == nil {
				resp.Body.Close()
				t.Error("request with an expired token succeeded")
			}
			if len(*reqs) != 0 {
				t.Errorf("%d requests reached the provider", len(*reqs))
			}
		})
	}
}

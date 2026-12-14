package clientassertion

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func writeAssertion(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

type recorded struct {
	method        string
	path          string
	authorization string
	form          url.Values
}

// newServer records every request and answers token requests with a token.
func newServer(t *testing.T, handle func(w http.ResponseWriter, r *http.Request) bool) (*httptest.Server, *[]recorded) {
	t.Helper()
	var reqs []recorded
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		reqs = append(reqs, recorded{r.Method, r.URL.Path, r.Header.Get("Authorization"), form})
		if handle != nil && handle(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"at","refresh_token":"rt","token_type":"Bearer","expires_in":3600}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &reqs
}

func oauth2Config(srv *httptest.Server) *oauth2.Config {
	return &oauth2.Config{
		ClientID: "dex-a",
		Endpoint: oauth2.Endpoint{
			AuthURL:   srv.URL + "/auth",
			TokenURL:  srv.URL + "/token",
			AuthStyle: oauth2.AuthStyleInParams,
		},
		RedirectURL: "https://dex-a.example.com/callback",
	}
}

func TestReadFile(t *testing.T) {
	if got, err := ReadFile(writeAssertion(t, "  jwt\n")); err != nil || got != "jwt" {
		t.Errorf("ReadFile = %q, %v; want %q, nil", got, err, "jwt")
	}
	if _, err := ReadFile(writeAssertion(t, " \n")); err == nil {
		t.Error("ReadFile of a blank file: want an error")
	}
	if _, err := ReadFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("ReadFile of a missing file: want an error")
	}
}

func TestNewHTTPClientArguments(t *testing.T) {
	for _, tc := range []struct {
		tokenURL, path string
		ok             bool
	}{
		{"https://idp.example.com/token", "/var/run/token", true},
		{"HTTPS://idp.example.com/token?tenant=a", "/var/run/token", true},
		{"http://localhost:5556/token", "/var/run/token", true},
		{"http://127.0.0.1:5556/token", "/var/run/token", true},
		{"http://[::1]:5556/token", "/var/run/token", true},
		{"https://idp.example.com/token", "", false},
		{"/token", "/var/run/token", false},
		{"://bad", "/var/run/token", false},
		{"http://idp.example.com/token", "/var/run/token", false},
		{"http://localhost.example.com/token", "/var/run/token", false},
		{"ftp://idp.example.com/token", "/var/run/token", false},
		{"https://idp.example.com/token#frag", "/var/run/token", false},
	} {
		_, err := NewHTTPClient(nil, tc.tokenURL, tc.path)
		if tc.ok && err != nil {
			t.Errorf("NewHTTPClient(nil, %q, %q): %v", tc.tokenURL, tc.path, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("NewHTTPClient(nil, %q, %q): want an error", tc.tokenURL, tc.path)
		}
	}
}

func TestExchangeOverTLS(t *testing.T) {
	var got url.Values
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got, _ = url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"access_token":"at","token_type":"Bearer","expires_in":3600}`)
	}))
	defer srv.Close()

	cfg := oauth2Config(srv)
	client, err := NewHTTPClient(srv.Client(), cfg.Endpoint.TokenURL, writeAssertion(t, "jwt"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
	if _, err := cfg.Exchange(ctx, "code"); err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if got.Get("client_assertion") != "jwt" {
		t.Errorf("client_assertion = %q, want %q", got.Get("client_assertion"), "jwt")
	}
}

// TestEchoedAssertionIsRedacted checks that a token endpoint error that echoes
// the request, in whatever encoding, does not put the assertion or the refresh
// token in the error dex logs, and keeps the OAuth error code.
func TestEchoedAssertionIsRedacted(t *testing.T) {
	const (
		assertion    = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzZWNyZXQifQ.c2lnbmF0dXJl"
		refreshToken = "upstream-refresh-secret"
	)
	for _, tc := range []struct {
		name     string
		respond  func(w http.ResponseWriter, form url.Values)
		wantCode string
	}{
		{"error_description", func(w http.ResponseWriter, form url.Values) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"invalid_client","error_description":"bad assertion `+form.Get("client_assertion")+`"}`)
		}, "invalid_client"},
		{"escaped echo", func(w http.ResponseWriter, form url.Values) {
			// golang.org/x/oauth2 decodes the escapes: byte replacement in
			// the raw body would miss it.
			escaped := strings.ReplaceAll(form.Get("client_assertion"), ".", `\u002e`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"error":"invalid_grant","error_description":"`+escaped+` `+form.Get("refresh_token")+`"}`)
		}, "invalid_grant"},
		{"form-encoded echo", func(w http.ResponseWriter, form url.Values) {
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, url.Values{"error": {"invalid_request"}, "error_description": {form.Encode()}}.Encode())
		}, "invalid_request"},
		{"JSON error with success status", func(w http.ResponseWriter, form url.Values) {
			w.Header().Set("Content-Type", "application/json")
			escaped := strings.ReplaceAll(form.Get("client_assertion"), ".", `\u002e`)
			io.WriteString(w, `{"error":"invalid_grant","error_description":"`+escaped+`","error_uri":"`+form.Get("refresh_token")+`"}`)
		}, "invalid_grant"},
		{"form error with success status", func(w http.ResponseWriter, form url.Values) {
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
			io.WriteString(w, url.Values{"error": {"invalid_request"}, "error_description": {form.Encode()}}.Encode())
		}, "invalid_request"},
		{"credential in error code", func(w http.ResponseWriter, form url.Values) {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"access_token":"ignored","error":"`+form.Get("refresh_token")+`"}`)
		}, "server_error"},
		{"raw body", func(w http.ResponseWriter, form url.Values) {
			w.WriteHeader(http.StatusBadGateway)
			io.WriteString(w, "upstream rejected "+form.Encode())
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newServer(t, func(w http.ResponseWriter, r *http.Request) bool {
				return false
			})
			srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				form, _ := url.ParseQuery(string(body))
				tc.respond(w, form)
			})
			cfg := oauth2Config(srv)
			client, err := NewHTTPClient(srv.Client(), cfg.Endpoint.TokenURL, writeAssertion(t, assertion))
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
			// A refresh, so that the request also carries a refresh token.
			_, err = cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: refreshToken}).Token()
			if err == nil {
				t.Fatal("refresh succeeded")
			}
			for _, secret := range []string{assertion, refreshToken, "eyJzdWIiOiJzZWNyZXQifQ"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error carries %q: %v", secret, err)
				}
			}
			var retrieveErr *oauth2.RetrieveError
			if !errors.As(err, &retrieveErr) {
				t.Fatalf("error %T is not a RetrieveError", err)
			}
			if retrieveErr.ErrorCode != tc.wantCode {
				t.Errorf("error code %q, want %q", retrieveErr.ErrorCode, tc.wantCode)
			}
		})
	}
}

func TestExchangeAndRefreshSendAssertion(t *testing.T) {
	srv, reqs := newServer(t, nil)
	path := writeAssertion(t, "first\n")
	cfg := oauth2Config(srv)
	cfg.ClientSecret = "must-not-be-sent"

	client, err := NewHTTPClient(srv.Client(), cfg.Endpoint.TokenURL, path)
	if err != nil {
		t.Fatal(err)
	}
	clock := setClock(client)
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)

	tok, err := cfg.Exchange(ctx, "code", oauth2.VerifierOption("verifier"))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}

	// The platform rotates the file, and the cached assertion, which is not
	// a JWT, is due again after a minute.
	if err := os.WriteFile(path, []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	clock.advance(unknownLifetimeCacheTime)
	tok.Expiry = time.Now().Add(-time.Hour)
	if _, err := cfg.TokenSource(ctx, tok).Token(); err != nil {
		t.Fatalf("refresh: %v", err)
	}

	if len(*reqs) != 2 {
		t.Fatalf("got %d requests, want 2", len(*reqs))
	}
	for i, want := range []struct{ assertion, grantType string }{
		{"first", "authorization_code"},
		{"second", "refresh_token"},
	} {
		r := (*reqs)[i]
		if got := r.form.Get("client_assertion"); got != want.assertion {
			t.Errorf("request %d: client_assertion = %q, want %q", i, got, want.assertion)
		}
		if got := r.form.Get("client_assertion_type"); got != TypeJWTBearer {
			t.Errorf("request %d: client_assertion_type = %q", i, got)
		}
		if got := r.form.Get("grant_type"); got != want.grantType {
			t.Errorf("request %d: grant_type = %q, want %q", i, got, want.grantType)
		}
		if got := r.form.Get("client_id"); got != "dex-a" {
			t.Errorf("request %d: client_id = %q", i, got)
		}
		if r.form.Has("client_secret") || r.authorization != "" {
			t.Errorf("request %d sent a secret: form %v, Authorization %q", i, r.form, r.authorization)
		}
	}
	if got := (*reqs)[0].form.Get("code_verifier"); got != "verifier" {
		t.Errorf("code_verifier = %q, want it kept", got)
	}
}

func TestOnlyTokenEndpointPostsAreChanged(t *testing.T) {
	srv, reqs := newServer(t, nil)
	client, err := NewHTTPClient(srv.Client(), srv.URL+"/token", writeAssertion(t, "jwt"))
	if err != nil {
		t.Fatal(err)
	}

	post := func(path, contentType string) {
		resp, err := client.Post(srv.URL+path, contentType, strings.NewReader("a=b"))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	resp, err := client.Get(srv.URL + "/token")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	post("/token/other", "application/x-www-form-urlencoded")
	post("/token", "application/json")
	post("/userinfo", "application/x-www-form-urlencoded")
	post("/token?tenant=other", "application/x-www-form-urlencoded")
	post("/%74oken", "application/x-www-form-urlencoded")

	for _, r := range *reqs {
		if r.form.Has("client_assertion") {
			t.Errorf("%s %s got an assertion", r.method, r.path)
		}
	}
}

func TestConfiguredQueryIsKept(t *testing.T) {
	srv, reqs := newServer(t, nil)
	client, err := NewHTTPClient(srv.Client(), srv.URL+"/token?tenant=a", writeAssertion(t, "jwt"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Post(srv.URL+"/token?tenant=a", "application/x-www-form-urlencoded", strings.NewReader("grant_type=x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if len(*reqs) != 1 || (*reqs)[0].form.Get("client_assertion") != "jwt" {
		t.Errorf("token request with the configured query did not get the assertion: %+v", *reqs)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	srv, reqs := newServer(t, func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/token" {
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
			return true
		}
		return false
	})
	cfg := oauth2Config(srv)
	client, err := NewHTTPClient(srv.Client(), cfg.Endpoint.TokenURL, writeAssertion(t, "jwt"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)

	if _, err := cfg.Exchange(ctx, "code"); err == nil {
		t.Error("Exchange succeeded through a redirect")
	}
	for _, r := range *reqs {
		if r.path != "/token" {
			t.Errorf("redirect followed to %s", r.path)
		}
	}
}

func TestUnreadableAssertionFailsTheRequest(t *testing.T) {
	srv, reqs := newServer(t, nil)
	path := writeAssertion(t, "jwt")
	cfg := oauth2Config(srv)
	client, err := NewHTTPClient(srv.Client(), cfg.Endpoint.TokenURL, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
	if _, err := cfg.Exchange(ctx, "code"); err == nil {
		t.Error("Exchange succeeded without an assertion")
	}
	if len(*reqs) != 0 {
		t.Errorf("sent %d requests without an assertion", len(*reqs))
	}
}

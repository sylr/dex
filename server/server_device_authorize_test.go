package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/dexidp/dex/server/device"
	"github.com/dexidp/dex/storage"
)

func TestHandleDeviceCode(t *testing.T) {
	t0 := time.Now()

	now := func() time.Time { return t0 }

	tests := []struct {
		testName               string
		clientID               string
		codeChallengeMethod    string
		requestType            string
		scopes                 []string
		expectedResponseCode   int
		expectedContentType    string
		expectedServerResponse string
	}{
		{
			testName:             "New Code",
			clientID:             "test",
			requestType:          "POST",
			scopes:               []string{"openid", "profile", "email"},
			expectedResponseCode: http.StatusOK,
			expectedContentType:  "application/json",
		},
		{
			testName:             "Invalid request Type (GET)",
			clientID:             "test",
			requestType:          "GET",
			scopes:               []string{"openid", "profile", "email"},
			expectedResponseCode: http.StatusBadRequest,
			expectedContentType:  "application/json",
		},
		{
			testName:             "New Code with valid PKCE",
			clientID:             "test",
			requestType:          "POST",
			scopes:               []string{"openid", "profile", "email"},
			codeChallengeMethod:  "S256",
			expectedResponseCode: http.StatusOK,
			expectedContentType:  "application/json",
		},
		{
			testName:             "Invalid code challenge method",
			clientID:             "test",
			requestType:          "POST",
			codeChallengeMethod:  "invalid",
			scopes:               []string{"openid", "profile", "email"},
			expectedResponseCode: http.StatusBadRequest,
			expectedContentType:  "application/json",
		},
		{
			testName:             "New Code without scope",
			clientID:             "test",
			requestType:          "POST",
			scopes:               []string{},
			expectedResponseCode: http.StatusOK,
			expectedContentType:  "application/json",
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			// Setup a dex server.
			httpServer, s := newTestServer(t, func(c *Config) {
				c.Issuer += "/non-root-path"
				c.Now = now
			})
			defer httpServer.Close()

			if err := s.storage.CreateClient(t.Context(), storage.Client{ID: "test", Public: true}); err != nil {
				t.Fatal(err)
			}

			u, err := url.Parse(s.issuerURL.String())
			if err != nil {
				t.Fatalf("Could not parse issuer URL %v", err)
			}
			u.Path = path.Join(u.Path, "device/code")

			data := url.Values{}
			data.Set("client_id", tc.clientID)
			data.Set("code_challenge_method", tc.codeChallengeMethod)
			for _, scope := range tc.scopes {
				data.Add("scope", scope)
			}
			req, _ := http.NewRequest(tc.requestType, u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; param=value")

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != tc.expectedResponseCode {
				t.Errorf("Unexpected Response Type.  Expected %v got %v", tc.expectedResponseCode, rr.Code)
			}

			if rr.Header().Get("content-type") != tc.expectedContentType {
				t.Errorf("Unexpected Response Content Type.  Expected %v got %v", tc.expectedContentType, rr.Header().Get("content-type"))
			}

			body, err := io.ReadAll(rr.Body)
			if err != nil {
				t.Errorf("Could read token response %v", err)
			}
			if tc.expectedResponseCode == http.StatusOK {
				var resp device.DeviceCodeResponse
				if err := json.Unmarshal(body, &resp); err != nil {
					t.Errorf("Unexpected Device Code Response Format %v", string(body))
				}
			}
		})
	}
}

func TestVerifyCodeResponse(t *testing.T) {
	t0 := time.Now()

	now := func() time.Time { return t0 }

	tests := []struct {
		testName             string
		testDeviceRequest    storage.DeviceRequest
		userCode             string
		expectedResponseCode int
		expectedAuthPath     string
		shouldRedirectToAuth bool
	}{
		{
			testName: "Unknown user code",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(5 * time.Minute),
			},
			userCode:             "CODE-TEST",
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "Expired user code",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(-5 * time.Minute),
			},
			userCode:             "ABCD-WXYZ",
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "No user code",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(-5 * time.Minute),
			},
			userCode:             "",
			expectedResponseCode: http.StatusBadRequest,
		},
		{
			testName: "Valid user code, expect redirect to auth endpoint with device callback",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(5 * time.Minute),
			},
			userCode:             "ABCD-WXYZ",
			expectedResponseCode: http.StatusFound,
			expectedAuthPath:     "/auth",
			shouldRedirectToAuth: true,
		},
		{
			testName: "User code typed without the dash, in lower case and with spaces",
			testDeviceRequest: storage.DeviceRequest{
				UserCode:   "ABCD-WXYZ",
				DeviceCode: "f00bar",
				ClientID:   "testclient",
				Scopes:     []string{"openid", "profile", "offline_access"},
				Expiry:     now().Add(5 * time.Minute),
			},
			userCode:             " abcd wxyz ",
			expectedResponseCode: http.StatusFound,
			expectedAuthPath:     "/auth",
			shouldRedirectToAuth: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			ctx := t.Context()

			// Setup a dex server.
			httpServer, s := newTestServer(t, func(c *Config) {
				c.Issuer += "/non-root-path"
				c.Now = now
			})
			defer httpServer.Close()

			if err := s.storage.CreateDeviceRequest(ctx, tc.testDeviceRequest); err != nil {
				t.Fatalf("Failed to store device token %v", err)
			}

			u, err := url.Parse(s.issuerURL.String())
			if err != nil {
				t.Fatalf("Could not parse issuer URL %v", err)
			}

			u.Path = path.Join(u.Path, "device/auth/verify_code")
			data := url.Values{}
			data.Set("user_code", tc.userCode)
			req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded; param=value")

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			if rr.Code != tc.expectedResponseCode {
				t.Errorf("Unexpected Response Type.  Expected %v got %v", tc.expectedResponseCode, rr.Code)
			}

			location := rr.Header().Get("Location")
			if rr.Code == http.StatusFound && tc.shouldRedirectToAuth {
				// Parse the redirect location
				redirectURL, err := url.Parse(location)
				if err != nil {
					t.Errorf("Could not parse redirect URL: %v", err)
					return
				}

				// Check that the redirect path contains /auth
				if !strings.Contains(redirectURL.Path, tc.expectedAuthPath) {
					t.Errorf("Invalid Redirect Path. Expected to contain %q got %q", tc.expectedAuthPath, redirectURL.Path)
				}

				// Check that redirect_uri parameter contains /device/callback
				if !strings.Contains(location, "redirect_uri=%2Fnon-root-path%2Fdevice%2Fcallback") {
					t.Errorf("Invalid redirect_uri parameter. Expected to contain /device/callback (URL encoded), got %v", location)
				}
			}
		})
	}
}

// A Basic Authorization header that does not decode still marks a Basic auth
// attempt, so the 401 carries the Basic challenge (RFC 6749 §5.2).
func TestDeviceCodeMalformedBasicAuth(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()

	req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/code"), strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Basic not-valid-base64")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d: %s", http.StatusUnauthorized, rr.Code, rr.Body)
	}
	if got, want := rr.Header().Get("WWW-Authenticate"), `Basic realm="dex"`; got != want {
		t.Errorf("expected WWW-Authenticate %q, got %q", want, got)
	}
}

func TestDeviceCodeClientAuthentication(t *testing.T) {
	tests := []struct {
		name         string
		form         url.Values
		basicID      string
		basicSecret  string
		expectedCode int
		expectedID   string
	}{
		{"secret in form", url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}}, "", "", http.StatusOK, "conf"},
		{"secret in basic auth", url.Values{}, "conf", "s3cret", http.StatusOK, "conf"},
		{"missing client", url.Values{}, "", "", http.StatusUnauthorized, ""},
		{"unknown client", url.Values{"client_id": {"nope"}}, "", "", http.StatusUnauthorized, ""},
		{"wrong secret in form", url.Values{"client_id": {"conf"}, "client_secret": {"wrong"}}, "", "", http.StatusUnauthorized, ""},
		{"wrong secret in basic auth", url.Values{}, "conf", "wrong", http.StatusUnauthorized, ""},
		{"basic auth and form secret", url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}}, "conf", "s3cret", http.StatusBadRequest, ""},
		{"client assertion", url.Values{"client_id": {"conf"}, "client_assertion": {"jwt"}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}}, "", "", http.StatusUnauthorized, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			httpServer, s := newTestServer(t, nil)
			defer httpServer.Close()

			err := s.storage.CreateClient(t.Context(), storage.Client{
				ID:           "conf",
				Secret:       "s3cret",
				RedirectURIs: []string{s.issuerURL.AbsPath("/device/callback")},
			})
			if err != nil {
				t.Fatal(err)
			}

			req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/code"), strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.basicID != "" {
				req.SetBasicAuth(tc.basicID, tc.basicSecret)
			}
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != tc.expectedCode {
				t.Fatalf("expected status %d, got %d: %s", tc.expectedCode, rr.Code, rr.Body)
			}
			// Dex challenges every 401, including failed form authentication.
			wantChallenge := ""
			if rr.Code == http.StatusUnauthorized {
				wantChallenge = `Basic realm="dex"`
			}
			if got := rr.Header().Get("WWW-Authenticate"); got != wantChallenge {
				t.Errorf("expected WWW-Authenticate %q, got %q", wantChallenge, got)
			}
			if tc.expectedID == "" {
				return
			}
			var resp device.DeviceCodeResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			dr, err := s.storage.GetDeviceRequest(t.Context(), resp.UserCode)
			if err != nil {
				t.Fatal(err)
			}
			if dr.ClientID != tc.expectedID {
				t.Errorf("stored client_id %q, want %q", dr.ClientID, tc.expectedID)
			}
		})
	}
}

// TestBasicAuthenticationAtEndpoints verifies, on /token and /device/code, that
// a failed Basic authentication gets the Basic challenge (RFC 6749 §5.2), that
// another Authorization scheme is refused rather than ignored, and that a public
// client may send Basic with an empty password.
func TestBasicAuthenticationAtEndpoints(t *testing.T) {
	tests := []struct {
		name          string
		basic         [2]string // id, secret; empty id means none
		header        string    // raw Authorization header, when basic is empty
		wantStatus    int
		wantChallenge bool
	}{
		{name: "wrong password", basic: [2]string{"conf", "wrong"}, wantStatus: http.StatusUnauthorized, wantChallenge: true},
		{name: "confidential without password", basic: [2]string{"conf", ""}, wantStatus: http.StatusUnauthorized, wantChallenge: true},
		{name: "unsupported scheme", header: "Bearer token", wantStatus: http.StatusUnauthorized, wantChallenge: true},
	}
	for _, endpoint := range []string{"/token", "/device/code"} {
		for _, tc := range tests {
			t.Run(endpoint+" "+tc.name, func(t *testing.T) {
				httpServer, s := newTestServer(t, nil)
				defer httpServer.Close()
				if err := s.storage.CreateClient(t.Context(), storage.Client{
					ID:           "conf",
					Secret:       "s3cret",
					RedirectURIs: []string{s.issuerURL.AbsPath("/device/callback")},
				}); err != nil {
					t.Fatal(err)
				}

				form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}}
				req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath(endpoint), strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				if tc.basic[0] != "" {
					req.SetBasicAuth(tc.basic[0], tc.basic[1])
				} else {
					req.Header.Set("Authorization", tc.header)
				}
				rr := httptest.NewRecorder()
				s.ServeHTTP(rr, req)

				if rr.Code != tc.wantStatus {
					t.Fatalf("status %d, want %d: %s", rr.Code, tc.wantStatus, rr.Body)
				}
				got := rr.Header().Get("WWW-Authenticate")
				if tc.wantChallenge && got != `Basic realm="dex"` {
					t.Errorf("WWW-Authenticate = %q, want the Basic challenge", got)
				}
			})
		}
	}
}

// TestDeviceCodePublicClientBasicEmptyPassword verifies that a public client
// that identifies itself with Basic and an empty password, as some libraries
// do, still gets a device code.
func TestDeviceCodePublicClientBasicEmptyPassword(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	if err := s.storage.CreateClient(t.Context(), storage.Client{
		ID:           "pub",
		Public:       true,
		RedirectURIs: []string{s.issuerURL.AbsPath("/device/callback")},
	}); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/code"), strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("pub", "")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status %d, want %d: %s", rr.Code, http.StatusOK, rr.Body)
	}
}

// TestDeviceCodeCredentialsInQuery verifies that /device/code ignores client
// credentials sent in the query string, which ends up in access logs.
func TestDeviceCodeCredentialsInQuery(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()

	if err := s.storage.CreateClient(t.Context(), storage.Client{
		ID:           "conf",
		Secret:       "s3cret",
		RedirectURIs: []string{s.issuerURL.AbsPath("/device/callback")},
	}); err != nil {
		t.Fatal(err)
	}

	query := url.Values{"client_id": {"conf"}, "client_secret": {"s3cret"}}
	req := httptest.NewRequest(http.MethodPost, s.issuerURL.AbsPath("/device/code")+"?"+query.Encode(), strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d: %s", http.StatusUnauthorized, rr.Code, rr.Body)
	}
}

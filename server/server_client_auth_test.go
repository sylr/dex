package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// TestUnauthorizedCarriesChallenge checks at the HTTP level that every 401 of
// the token and device endpoints carries a WWW-Authenticate challenge
// (RFC 9110 §15.5.2), whichever way the client authenticated, and that device
// polling refuses a client assertion rather than ignore it.
func TestUnauthorizedCarriesChallenge(t *testing.T) {
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{
		ID: "app", Secret: "s3cret", Name: "App", RedirectURIs: []string{"https://app.example.com/callback"},
	}))
	assertion := url.Values{
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {"jwt"},
	}
	with := func(form url.Values, more url.Values) url.Values {
		out := url.Values{}
		for k, v := range form {
			out[k] = v
		}
		for k, v := range more {
			out[k] = v
		}
		return out
	}

	for _, tc := range []struct {
		name     string
		path     string
		form     url.Values
		wantCode string
	}{
		{"wrong secret in the form", "/token", url.Values{
			"grant_type": {"client_credentials"}, "client_id": {"app"}, "client_secret": {"wrong"},
		}, oauth2.InvalidClient},
		{"unknown client", "/token", url.Values{
			"grant_type": {"client_credentials"}, "client_id": {"nobody"}, "client_secret": {"x"},
		}, oauth2.InvalidClient},
		{"unsupported assertion type", "/token", url.Values{
			"grant_type": {"client_credentials"}, "client_id": {"app"},
			"client_assertion_type": {"urn:example:other"}, "client_assertion": {"jwt"},
		}, oauth2.InvalidClient},
		{"assertion at the device endpoint", "/device/code", with(url.Values{"client_id": {"app"}}, assertion), oauth2.InvalidClient},
		{"assertion when polling for a device token", "/token", with(url.Values{
			"grant_type": {"urn:ietf:params:oauth:grant-type:device_code"}, "device_code": {"code"}, "client_id": {"app"},
		}, assertion), oauth2.InvalidClient},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, s.issuerURL.String()+tc.path, strings.NewReader(tc.form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			require.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
			require.Equal(t, oauth2.BasicChallenge, rr.Header().Get("WWW-Authenticate"))
			var body struct {
				Error string `json:"error"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
			require.Equal(t, tc.wantCode, body.Error)
		})
	}
}

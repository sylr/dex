package server

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/federation"
	"github.com/dexidp/dex/storage"
)

// TestFederatedClientCredentials authenticates a static client with a
// Kubernetes service account token sent as a client_assertion.
func TestFederatedClientCredentials(t *testing.T) {
	const (
		k8sIssuer = "https://kubernetes.default.svc.cluster.local"
		subject   = "system:serviceaccount:apps:reporting"
	)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k8s", Algorithm: "RS256", Use: "sig"}}})
	require.NoError(t, err)
	jwksFile := filepath.Join(t.TempDir(), "jwks.json")
	require.NoError(t, os.WriteFile(jwksFile, jwks, 0o600))

	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		verifier, err := federation.New(federation.Config{
			Audience: c.Issuer,
			Clients: map[string]federation.Client{
				"reporting": {Credentials: []federation.Credential{{Issuer: k8sIssuer, Subject: subject, JWKSFile: jwksFile}}},
			},
		})
		require.NoError(t, err)
		c.ClientAssertions = verifier
	})
	defer httpServer.Close()
	// Static clients with federated credentials have no secret.
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "reporting", Name: "Reporting"}))
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: "other", Secret: "s3cret", Name: "Other"}))

	sign := func(audience string) string {
		sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k8s"}}, nil)
		require.NoError(t, err)
		now := time.Now()
		payload, err := json.Marshal(map[string]any{
			"iss": k8sIssuer, "sub": subject, "aud": []string{audience},
			"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		})
		require.NoError(t, err)
		jws, err := sig.Sign(payload)
		require.NoError(t, err)
		token, err := jws.CompactSerialize()
		require.NoError(t, err)
		return token
	}
	valid := sign(s.issuerURL.String())

	tests := []struct {
		name     string
		form     url.Values
		wantCode int
	}{
		{"valid assertion", url.Values{
			"client_id":             {"reporting"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {valid},
		}, http.StatusOK},
		{"assertion for another audience", url.Values{
			"client_id":             {"reporting"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {sign("https://api.example.com")},
		}, http.StatusUnauthorized},
		{"assertion presented by another client", url.Values{
			"client_id":             {"other"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {valid},
		}, http.StatusUnauthorized},
		{"assertion with a secret", url.Values{
			"client_id":             {"reporting"},
			"client_secret":         {"anything"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {valid},
		}, http.StatusBadRequest},
		{"empty secret", url.Values{
			"client_id": {"reporting"},
		}, http.StatusUnauthorized},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{"grant_type": {"client_credentials"}}
			for k, v := range tc.form {
				form[k] = v
			}
			req := httptest.NewRequest(http.MethodPost, s.issuerURL.String()+"/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			require.Equal(t, tc.wantCode, rr.Code, rr.Body.String())
			if tc.wantCode == http.StatusOK {
				var resp struct {
					AccessToken string `json:"access_token"`
				}
				require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
				require.NotEmpty(t, resp.AccessToken)
			}
		})
	}
}

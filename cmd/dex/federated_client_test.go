package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ghodss/yaml"
	"github.com/go-jose/go-jose/v4"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server"
	"github.com/dexidp/dex/server/federation"
	"github.com/dexidp/dex/server/signer"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

// TestFederatedStaticClientFromConfig follows a federated static client from
// the YAML configuration, through idEnv and the static client storage, to the
// token endpoint, as dex serve wires it.
func TestFederatedStaticClientFromConfig(t *testing.T) {
	const (
		k8sIssuer = "https://kubernetes.default.svc.cluster.local"
		subject   = "system:serviceaccount:apps:reporting"
	)
	t.Setenv("DEX_TEST_REPORTING_ID", "reporting")

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k8s", Algorithm: "RS256", Use: "sig"}}})
	require.NoError(t, err)
	jwksFile := filepath.Join(t.TempDir(), "jwks.json")
	require.NoError(t, os.WriteFile(jwksFile, jwks, 0o600))

	var dex *server.Server
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { dex.ServeHTTP(w, r) }))
	defer httpServer.Close()

	raw := `
issuer: ` + httpServer.URL + `
storage:
  type: memory
web:
  http: 127.0.0.1:5556
oauth2:
  grantTypes: [client_credentials]
staticClients:
- idEnv: DEX_TEST_REPORTING_ID
  name: Reporting
  federatedCredentials:
  - issuer: ` + k8sIssuer + `
    subject: ` + subject + `
    jwksFile: ` + jwksFile + `
    maxTokenAge: 30m
`
	jsonData, err := yaml.YAMLToJSON([]byte(raw))
	require.NoError(t, err)
	var c Config
	require.NoError(t, configUnmarshaller(jsonData, &c))

	logger := slog.New(slog.DiscardHandler)
	federated := make(map[string]federation.Client)
	clients, err := resolveStaticClients(logger, c.StaticClients, nil, federated)
	require.NoError(t, err)
	verifier, err := federation.New(federation.Config{Audience: c.Issuer, Clients: federated, Logger: logger})
	require.NoError(t, err)

	sig, err := signer.NewMockSigner(key)
	require.NoError(t, err)
	store := memory.New(logger)
	// dex refuses to start without a connector, though this test uses none.
	require.NoError(t, store.CreateConnector(t.Context(), storage.Connector{ID: "mock", Type: "mockCallback", Name: "Mock"}))
	dex, err = server.NewServer(t.Context(), server.Config{
		Issuer:             c.Issuer,
		Storage:            storage.WithStaticClients(store, clients),
		AllowedGrantTypes:  c.OAuth2.GrantTypes,
		Logger:             logger,
		PrometheusRegistry: prometheus.NewRegistry(),
		Signer:             sig,
		ClientAssertions:   verifier,
		Web:                server.WebConfig{Dir: "../../web"},
	})
	require.NoError(t, err)

	sign := func(iat time.Time) string {
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k8s"}}, nil)
		require.NoError(t, err)
		payload, err := json.Marshal(map[string]any{
			"iss": k8sIssuer, "sub": subject, "aud": []string{c.Issuer},
			"iat": iat.Unix(), "nbf": iat.Unix(), "exp": iat.Add(2 * time.Hour).Unix(),
		})
		require.NoError(t, err)
		jws, err := s.Sign(payload)
		require.NoError(t, err)
		token, err := jws.CompactSerialize()
		require.NoError(t, err)
		return token
	}
	post := func(form url.Values) *http.Response {
		form.Set("grant_type", "client_credentials")
		resp, err := http.PostForm(httpServer.URL+"/token", form)
		require.NoError(t, err)
		t.Cleanup(func() { resp.Body.Close() })
		return resp
	}
	assertion := func(id, token string) url.Values {
		return url.Values{
			"client_id":             {id},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {token},
		}
	}

	resp := post(assertion("reporting", sign(time.Now())))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var body struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.NotEmpty(t, body.AccessToken)

	// maxTokenAge from the configuration applies.
	resp = post(assertion("reporting", sign(time.Now().Add(-time.Hour))))
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	// The client has no secret: one is refused, an empty one included.
	resp = post(url.Values{"client_id": {"reporting"}, "client_secret": {""}})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	// The client ID comes from idEnv: the variable's name is not an ID.
	resp = post(assertion("DEX_TEST_REPORTING_ID", sign(time.Now())))
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.True(t, strings.HasPrefix(resp.Header.Get("WWW-Authenticate"), "Basic"))
}

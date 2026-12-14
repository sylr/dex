package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/server/internal"
	"github.com/dexidp/dex/server/introspection"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

func toJSON(a interface{}) string {
	b, err := json.Marshal(a)
	if err != nil {
		return ""
	}

	return string(b)
}

func mockTestStorage(t *testing.T, s storage.Storage) {
	ctx := t.Context()
	c := storage.Client{
		ID:           "test",
		Secret:       "barfoo",
		RedirectURIs: []string{"foo://bar.com/", "https://auth.example.com"},
		Name:         "dex client",
		LogoURL:      "https://goo.gl/JIyzIC",
	}

	err := s.CreateClient(ctx, c)
	require.NoError(t, err)

	c1 := storage.Connector{
		ID:   "test",
		Type: "mockPassword",
		Name: "mockPassword",
		Config: []byte(`{
"username": "test",
"password": "test"
}`),
	}

	err = s.CreateConnector(ctx, c1)
	require.NoError(t, err)

	err = s.CreateRefresh(ctx, storage.RefreshToken{
		ID:            "test",
		Token:         "bar",
		ObsoleteToken: "",
		Nonce:         "foo",
		ClientID:      "test",
		ConnectorID:   "test",
		Scopes:        []string{"openid", "email", "profile", "groups"},
		CreatedAt:     time.Now().UTC().Round(time.Millisecond),
		LastUsed:      time.Now().UTC().Round(time.Millisecond),
		Claims: storage.Claims{
			UserID:        "1",
			Username:      "jane",
			Email:         "jane.doe@example.com",
			EmailVerified: true,
			Groups:        []string{"a", "b"},
		},
		ConnectorData: []byte(`{"some":"data"}`),
	})
	require.NoError(t, err)

	err = s.CreateRefresh(ctx, storage.RefreshToken{
		ID:            "expired",
		Token:         "bar",
		ObsoleteToken: "",
		Nonce:         "foo",
		ClientID:      "test",
		ConnectorID:   "test",
		Scopes:        []string{"openid", "email", "profile"},
		CreatedAt:     time.Now().AddDate(-1, 0, 0).UTC().Round(time.Millisecond),
		LastUsed:      time.Now().AddDate(-1, 0, 0).UTC().Round(time.Millisecond),
		Claims: storage.Claims{
			UserID:        "1",
			Username:      "jane",
			Email:         "jane.doe@example.com",
			EmailVerified: true,
			Groups:        []string{"a", "b"},
		},
		ConnectorData: []byte(`{"some":"data"}`),
	})
	require.NoError(t, err)

	err = s.CreateOfflineSessions(ctx, storage.OfflineSessions{
		UserID: "1",
		ConnID: "test",
		Refresh: map[string]*storage.RefreshTokenRef{
			"test":    {ID: "test", ClientID: "test"},
			"expired": {ID: "expired", ClientID: "test"},
		},
		ConnectorData: nil,
	})
	require.NoError(t, err)
}

func getIntrospectionValue(issuerURL url.URL, issuedAt time.Time, expiry time.Time, tokenUse string) *introspection.Introspection {
	trueValue := true
	return &introspection.Introspection{
		Active:    true,
		ClientID:  "test",
		Subject:   "CgExEgR0ZXN0",
		Expiry:    expiry.Unix(),
		IssuedAt:  issuedAt.Unix(),
		NotBefore: issuedAt.Unix(),
		Audience: []string{
			"test",
		},
		Issuer:    issuerURL.String(),
		TokenType: "Bearer",
		TokenUse:  tokenUse,
		Extra: introspection.IntrospectionExtra{
			Email:         "jane.doe@example.com",
			EmailVerified: &trueValue,
			Groups: []string{
				"a",
				"b",
			},
			Name: "jane",
		},
	}
}

func TestHandleIntrospect(t *testing.T) {
	t0 := time.Now()

	ctx := t.Context()

	// Setup a dex server.
	now := func() time.Time { return t0 }

	refreshTokenPolicy := tokens.NewRefreshStrategy(true, 24*time.Hour, 0, 0, now)

	httpServer, s := newTestServer(t, func(c *Config) {
		c.Issuer += "/non-root-path"
		c.RefreshTokenPolicy = refreshTokenPolicy
		c.Now = now
	})
	defer httpServer.Close()

	mockTestStorage(t, s.storage)

	activeAccessToken, expiry, err := s.issuer.SignIDToken(ctx, tokens.Authorization{
		Client: storage.Client{ID: "test"},
		Claims: storage.Claims{
			UserID:        "1",
			Username:      "jane",
			Email:         "jane.doe@example.com",
			EmailVerified: true,
			Groups:        []string{"a", "b"},
		},
		Scopes:      []string{"openid", "email", "profile", "groups"},
		Nonce:       "foo",
		ConnectorID: "test",
	}, "", "")
	require.NoError(t, err)

	activeRefreshToken, err := internal.Marshal(&internal.RefreshToken{RefreshId: "test", Token: "bar"})
	require.NoError(t, err)
	expiredRefreshToken, err := internal.Marshal(&internal.RefreshToken{RefreshId: "expired", Token: "bar"})
	require.NoError(t, err)

	inactiveResponse := "{\"active\":false}\n"
	badRequestResponse := `{"error":"invalid_request","error_description":"The POST body can not be empty."}`

	tests := []struct {
		testName           string
		token              string
		tokenType          string
		response           string
		responseStatusCode int
	}{
		// No token
		{
			testName:           "No token",
			response:           badRequestResponse,
			responseStatusCode: 400,
		},
		// Access token tests
		{
			testName:           "Access Token: active",
			token:              activeAccessToken,
			response:           toJSON(getIntrospectionValue(s.issuerURL.URL, t0, expiry, "access_token")),
			responseStatusCode: 200,
		},
		{
			testName:           "Access Token: wrong",
			token:              "fake-token",
			response:           inactiveResponse,
			responseStatusCode: 200,
		},
		// Refresh token tests
		{
			testName:           "Refresh Token: active",
			token:              activeRefreshToken,
			response:           toJSON(getIntrospectionValue(s.issuerURL.URL, t0, t0.Add(refreshTokenPolicy.AbsoluteLifetime()), "refresh_token")),
			responseStatusCode: 200,
		},
		{
			testName:           "Refresh Token: expired",
			token:              expiredRefreshToken,
			response:           inactiveResponse,
			responseStatusCode: 200,
		},
		{
			testName:           "Refresh Token: active => false (wrong)",
			token:              "fake-token",
			response:           inactiveResponse,
			responseStatusCode: 200,
		},
	}

	for _, tc := range tests {
		t.Run(tc.testName, func(t *testing.T) {
			data := url.Values{}
			if tc.token != "" {
				data.Set("token", tc.token)
			}
			if tc.tokenType != "" {
				data.Set("token_type_hint", tc.tokenType)
			}

			u, err := url.Parse(s.issuerURL.String())
			if err != nil {
				t.Fatalf("Could not parse issuer URL %v", err)
			}
			u.Path = path.Join(u.Path, "token", "introspect")

			req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth("test", "barfoo")

			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)

			if rr.Code != tc.responseStatusCode {
				t.Errorf("%s: Unexpected Response Type.  Expected %v got %v", tc.testName, tc.responseStatusCode, rr.Code)
			}

			result, _ := io.ReadAll(rr.Body)
			if string(result) != tc.response {
				t.Errorf("%s: Unexpected Response.  Expected %q got %q", tc.testName, tc.response, result)
			}
		})
	}
}

func TestIntrospectAuthorization(t *testing.T) {
	ts, s := newTestServerWithSessions(t, nil)
	defer ts.Close()
	ctx := t.Context()
	mockTestStorage(t, s.storage)
	for _, client := range []storage.Client{
		{ID: "api", Secret: "api-secret", TrustedPeers: []string{"test"}},
		{ID: "other", Secret: "secret"},
		{ID: "public", Public: true},
	} {
		require.NoError(t, s.storage.CreateClient(ctx, client))
	}
	access, _, err := s.issuer.SignAccessToken(ctx, tokens.Authorization{
		Client: storage.Client{ID: "test"}, Claims: storage.Claims{UserID: "1"},
		Scopes: []string{"openid", "audience:server:client_id:api"}, ConnectorID: "test",
	})
	require.NoError(t, err)
	refresh, err := internal.Marshal(&internal.RefreshToken{RefreshId: "test", Token: "bar"})
	require.NoError(t, err)

	check := func(token, id, secret string, status int, active bool) {
		t.Helper()
		data := url.Values{"token": {token}}
		req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token", "introspect").String(), bytes.NewBufferString(data.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if id != "" {
			req.SetBasicAuth(id, secret)
		}
		rr := httptest.NewRecorder()
		s.ServeHTTP(rr, req)
		require.Equal(t, status, rr.Code)
		require.Equal(t, "no-store", rr.Header().Get("Cache-Control"))
		if status == http.StatusUnauthorized {
			require.NotEmpty(t, rr.Header().Get("WWW-Authenticate"))
			require.NotContains(t, rr.Body.String(), "active")
		} else if !active {
			require.JSONEq(t, `{"active":false}`, rr.Body.String())
		} else {
			var response struct{ Active bool }
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &response))
			require.True(t, response.Active)
		}
	}
	for _, token := range []string{access, refresh} {
		check(token, "", "", http.StatusUnauthorized, false)
		check(token, "public", "", http.StatusUnauthorized, false)
		check(token, "test", "wrong", http.StatusUnauthorized, false)
		check(token, "other", "secret", http.StatusOK, false)
		check(token, "test", "barfoo", http.StatusOK, true)
	}
	check(access, "api", "api-secret", http.StatusOK, true)
	check(refresh, "api", "api-secret", http.StatusOK, false)

	require.NoError(t, s.storage.UpdateClient(ctx, "test", func(c storage.Client) (storage.Client, error) {
		c.RefreshTokenLifetime = storage.RefreshTokenLifetimeSession
		return c, nil
	}))
	newTestAuthSession(t, s, "1", "test", "sid")
	require.NoError(t, s.storage.UpdateOfflineSessions(ctx, "1", "test", func(o storage.OfflineSessions) (storage.OfflineSessions, error) {
		o.Refresh["test"].SessionID = "sid"
		return o, nil
	}))
	check(refresh, "test", "barfoo", http.StatusOK, true)
	require.NoError(t, s.storage.DeleteAuthSession(ctx, "sid"))
	check(refresh, "test", "barfoo", http.StatusOK, false)
}

func TestHandleIntrospectAccessTokenDeletedClient(t *testing.T) {
	ctx := t.Context()
	now := time.Now

	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = now
	})
	defer httpServer.Close()

	mockTestStorage(t, s.storage)
	require.NoError(t, s.storage.CreateClient(ctx, storage.Client{ID: "api", Secret: "api-secret", TrustedPeers: []string{"test"}}))

	accessToken, _, err := s.issuer.SignIDToken(ctx, tokens.Authorization{
		Client: storage.Client{ID: "test"},
		Claims: storage.Claims{
			UserID:   "1",
			Username: "jane",
			Email:    "jane.doe@example.com",
		},
		Scopes:      []string{"openid", "email", "profile", "audience:server:client_id:api"},
		ConnectorID: "test",
	}, "", "")
	require.NoError(t, err)

	// Delete the client the token was issued for. The access token itself stays
	// a valid JWT, but its client can no longer be resolved from storage.
	require.NoError(t, s.storage.DeleteClient(ctx, "test"))

	data := url.Values{}
	data.Set("token", accessToken)

	u, err := url.Parse(s.issuerURL.String())
	require.NoError(t, err)
	u.Path = path.Join(u.Path, "token", "introspect")

	req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("api", "api-secret")

	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	// RFC 7662 §2.2: a token that does not resolve on this server is reported as
	// inactive with a 200, not as a server error.
	require.Equal(t, http.StatusOK, rr.Code)
	require.Equal(t, "{\"active\":false}\n", rr.Body.String())
}

func TestHandleIntrospectRefreshTokenWithoutAbsoluteLifetime(t *testing.T) {
	// The test server's default refresh policy has no absolute lifetime, so the
	// refresh token never expires on a fixed date.
	httpServer, s := newTestServer(t, nil)
	defer httpServer.Close()

	mockTestStorage(t, s.storage)

	refreshToken, err := internal.Marshal(&internal.RefreshToken{RefreshId: "test", Token: "bar"})
	require.NoError(t, err)

	data := url.Values{}
	data.Set("token", refreshToken)

	req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token", "introspect").String(), bytes.NewBufferString(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test", "barfoo")

	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)

	var resp map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Equal(t, true, resp["active"])
	require.Equal(t, "refresh_token", resp["token_use"])
	require.Contains(t, resp, "iat")
	require.NotContains(t, resp, "exp", "a refresh token without an absolute lifetime must not report an expiry")
}

// TestHandleIntrospectTypedAccessToken checks that introspection and userinfo
// accept the at+jwt access token of a client with an ID-JAG policy.
func TestHandleIntrospectTypedAccessToken(t *testing.T) {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.IDJAG = &grants.IDJAGConfig{Policies: map[string]grants.IDJAGPolicy{"test": {}}}
	})
	defer httpServer.Close()

	mockTestStorage(t, s.storage)

	accessToken, _, err := s.issuer.SignAccessToken(t.Context(), tokens.Authorization{
		Client: storage.Client{ID: "test"},
		Claims: storage.Claims{
			UserID:   "1",
			Username: "jane",
			Email:    "jane.doe@example.com",
		},
		Scopes:      []string{"openid", "email", "profile"},
		ConnectorID: "test",
	})
	require.NoError(t, err)
	require.Equal(t, "at+jwt", tokenTyp(t, accessToken))

	userinfoURL, err := url.Parse(s.issuerURL.String())
	require.NoError(t, err)
	userinfoURL.Path = path.Join(userinfoURL.Path, "userinfo")
	userinfoReq, _ := http.NewRequest("GET", userinfoURL.String(), nil)
	userinfoReq.Header.Set("Authorization", "Bearer "+accessToken)
	userinfoRR := httptest.NewRecorder()
	s.ServeHTTP(userinfoRR, userinfoReq)
	require.Equal(t, http.StatusOK, userinfoRR.Code, "userinfo: %s", userinfoRR.Body.String())

	data := url.Values{}
	data.Set("token", accessToken)

	u, err := url.Parse(s.issuerURL.String())
	require.NoError(t, err)
	u.Path = path.Join(u.Path, "token", "introspect")

	req, _ := http.NewRequest("POST", u.String(), bytes.NewBufferString(data.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("test", "barfoo")

	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	var resp map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.Equal(t, true, resp["active"], "body: %s", rr.Body.String())
	require.Equal(t, "access_token", resp["token_use"])
}

func TestRefreshIntrospectionGrantedClaims(t *testing.T) {
	ts, s := newTestServer(t, nil)
	defer ts.Close()
	mockTestStorage(t, s.storage)
	token, err := internal.Marshal(&internal.RefreshToken{RefreshId: "test", Token: "bar"})
	require.NoError(t, err)
	for _, scope := range []string{"openid", "profile", "email", "groups"} {
		t.Run(scope, func(t *testing.T) {
			require.NoError(t, s.storage.UpdateRefreshToken(t.Context(), "test", func(r storage.RefreshToken) (storage.RefreshToken, error) {
				r.Scopes = []string{scope}
				r.Claims.PreferredUsername = "jane"
				r.Claims.Picture = "https://example.com/avatar"
				return r, nil
			}))
			data := url.Values{"token": {token}}
			req := httptest.NewRequest(http.MethodPost, s.issuerURL.JoinPath("token", "introspect").String(), bytes.NewBufferString(data.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.SetBasicAuth("test", "barfoo")
			rr := httptest.NewRecorder()
			s.ServeHTTP(rr, req)
			require.Equal(t, http.StatusOK, rr.Code)
			var result struct {
				Active   bool
				Username string
				Extra    introspection.IntrospectionExtra `json:"ext"`
			}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &result))
			require.True(t, result.Active)
			require.Equal(t, scope == "profile", result.Username != "")
			require.Equal(t, scope == "profile", result.Extra.PreferredUsername != "")
			require.Equal(t, scope == "profile", result.Extra.Name != "")
			require.Equal(t, scope == "profile", result.Extra.Picture != "")
			require.Equal(t, scope == "email", result.Extra.Email != "")
			require.Equal(t, scope == "email", result.Extra.EmailVerified != nil)
			require.Equal(t, scope == "groups", len(result.Extra.Groups) > 0)
		})
	}
}

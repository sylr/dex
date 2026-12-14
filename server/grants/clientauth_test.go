package grants

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
	"github.com/dexidp/dex/storage/memory"
)

const jwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func TestClientCredentials(t *testing.T) {
	type basic struct{ id, secret string }
	tests := []struct {
		name      string
		form      string // raw body, so repeated parameters can be expressed
		basic     *basic
		headers   []string // raw Authorization header values
		want      ClientAuth
		wantError string
	}{
		{
			name: "no credential",
			form: "client_id=app",
			want: ClientAuth{ID: "app", Method: ClientAuthNone},
		},
		{
			name: "empty secret counts as omitted",
			form: "client_id=app&client_secret=",
			want: ClientAuth{ID: "app", Method: ClientAuthNone},
		},
		{
			name: "secret in form",
			form: "client_id=app&client_secret=s3cret",
			want: ClientAuth{ID: "app", Method: ClientAuthSecretPost, Secret: "s3cret"},
		},
		{
			name:  "secret in header",
			basic: &basic{"app", "s3cret"},
			want:  ClientAuth{ID: "app", Method: ClientAuthSecretBasic, Secret: "s3cret"},
		},
		{
			name:  "header values are form-encoded",
			basic: &basic{url.QueryEscape("app:1"), url.QueryEscape("s3/cret")},
			want:  ClientAuth{ID: "app:1", Method: ClientAuthSecretBasic, Secret: "s3/cret"},
		},
		{
			name:  "header with the same client_id in form",
			form:  "client_id=app",
			basic: &basic{"app", "s3cret"},
			want:  ClientAuth{ID: "app", Method: ClientAuthSecretBasic, Secret: "s3cret"},
		},
		{
			name:  "header with an empty client_secret in form",
			form:  "client_secret=",
			basic: &basic{"app", "s3cret"},
			want:  ClientAuth{ID: "app", Method: ClientAuthSecretBasic, Secret: "s3cret"},
		},
		{
			name: "assertion",
			form: "client_id=app&client_assertion=jwt&client_assertion_type=" + url.QueryEscape(jwtBearer),
			want: ClientAuth{ID: "app", Method: ClientAuthJWTAssertion, Assertion: "jwt"},
		},
		{
			name:      "header with a different client_id in form",
			form:      "client_id=other",
			basic:     &basic{"app", "s3cret"},
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "header and secret in form",
			form:      "client_secret=s3cret",
			basic:     &basic{"app", "s3cret"},
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "header and assertion",
			form:      "client_assertion=jwt&client_assertion_type=" + url.QueryEscape(jwtBearer),
			basic:     &basic{"app", "s3cret"},
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "secret and assertion",
			form:      "client_id=app&client_secret=s3cret&client_assertion=jwt&client_assertion_type=" + url.QueryEscape(jwtBearer),
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "assertion without type",
			form:      "client_id=app&client_assertion=jwt",
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "assertion type without assertion",
			form:      "client_id=app&client_assertion_type=" + url.QueryEscape(jwtBearer),
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "assertion without client_id",
			form:      "client_assertion=jwt&client_assertion_type=" + url.QueryEscape(jwtBearer),
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "unsupported assertion type",
			form:      "client_id=app&client_assertion=jwt&client_assertion_type=urn:example:other",
			wantError: oauth2.InvalidClient,
		},
		{
			name:      "repeated client_id",
			form:      "client_id=app&client_id=other",
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "repeated client_secret",
			form:      "client_id=app&client_secret=a&client_secret=b",
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "repeated client_assertion",
			form:      "client_id=app&client_assertion=a&client_assertion=b&client_assertion_type=" + url.QueryEscape(jwtBearer),
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "header id improperly encoded",
			basic:     &basic{"%zz", "s3cret"},
			wantError: oauth2.InvalidRequest,
		},
		{
			name:  "header with an empty password identifies the client only",
			basic: &basic{"app", ""},
			want:  ClientAuth{ID: "app", Method: ClientAuthNone},
		},
		{
			name:      "unsupported Authorization scheme",
			form:      "client_id=app",
			headers:   []string{"Bearer token"},
			wantError: oauth2.InvalidClient,
		},
		{
			name:      "malformed Basic header",
			form:      "client_id=app",
			headers:   []string{"Basic !!!"},
			wantError: oauth2.InvalidClient,
		},
		{
			name:      "unusable header and secret in form",
			form:      "client_id=app&client_secret=s3cret",
			headers:   []string{"Bearer token"},
			wantError: oauth2.InvalidRequest,
		},
		{
			name:      "two Authorization headers",
			headers:   []string{"Basic YXBwOnMzY3JldA==", "Basic YXBwOnMzY3JldA=="},
			wantError: oauth2.InvalidRequest,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(tc.form))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			if tc.basic != nil {
				r.SetBasicAuth(tc.basic.id, tc.basic.secret)
			}
			for _, h := range tc.headers {
				r.Header.Add("Authorization", h)
			}
			require.NoError(t, r.ParseForm())

			got, oerr := ClientCredentials(r, r.PostForm)
			if tc.wantError != "" {
				require.NotNil(t, oerr)
				require.Equal(t, tc.wantError, oerr.Type)
				if oerr.Type == oauth2.InvalidClient && len(tc.headers) > 0 {
					require.Equal(t, oauth2.BasicChallenge, oerr.WWWAuthenticate)
				}
				return
			}
			require.Nil(t, oerr)
			if tc.basic != nil {
				tc.want.FromHeader = true
			}
			require.Equal(t, tc.want, got)
		})
	}
}

func TestAuthenticateClient(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	s := memory.New(logger)
	for _, c := range []storage.Client{
		{ID: "confidential", Secret: "s3cret"},
		// A confidential client that ended up without a secret, e.g. created
		// before dex refused that configuration. Nothing authenticates it.
		{ID: "no-secret"},
		{ID: "public", Public: true},
		{ID: "public-with-secret", Public: true, Secret: "s3cret"},
		// A client with federated credentials and no secret.
		{ID: "federated"},
	} {
		require.NoError(t, s.CreateClient(t.Context(), c))
	}
	assertions := fakeAssertions{"federated": "federated-jwt"}

	tests := []struct {
		name string
		auth ClientAuth
		ok   bool
	}{
		{"confidential with secret_post", ClientAuth{ID: "confidential", Method: ClientAuthSecretPost, Secret: "s3cret"}, true},
		{"confidential with secret_basic", ClientAuth{ID: "confidential", Method: ClientAuthSecretBasic, Secret: "s3cret"}, true},
		{"confidential with a wrong secret", ClientAuth{ID: "confidential", Method: ClientAuthSecretPost, Secret: "wrong"}, false},
		{"confidential without credential", ClientAuth{ID: "confidential", Method: ClientAuthNone}, false},
		{"confidential with an assertion", ClientAuth{ID: "confidential", Method: ClientAuthJWTAssertion, Assertion: "jwt"}, false},
		{"federated with its assertion", ClientAuth{ID: "federated", Method: ClientAuthJWTAssertion, Assertion: "federated-jwt"}, true},
		{"federated with another assertion", ClientAuth{ID: "federated", Method: ClientAuthJWTAssertion, Assertion: "other-jwt"}, false},
		{"federated with an empty secret", ClientAuth{ID: "federated", Method: ClientAuthSecretPost}, false},
		{"federated without credential", ClientAuth{ID: "federated", Method: ClientAuthNone}, false},
		{"no secret without credential", ClientAuth{ID: "no-secret", Method: ClientAuthNone}, false},
		{"no secret with an empty secret", ClientAuth{ID: "no-secret", Method: ClientAuthSecretPost}, false},
		{"public without credential", ClientAuth{ID: "public", Method: ClientAuthNone}, true},
		{"public with a secret", ClientAuth{ID: "public", Method: ClientAuthSecretPost, Secret: "anything"}, false},
		{"public with its secret", ClientAuth{ID: "public-with-secret", Method: ClientAuthSecretPost, Secret: "s3cret"}, true},
		{"public with a secret, without credential", ClientAuth{ID: "public-with-secret", Method: ClientAuthNone}, false},
		{"unknown client", ClientAuth{ID: "unknown", Method: ClientAuthNone}, false},
		{"no client_id", ClientAuth{Method: ClientAuthNone}, false},
		{"public identified by the header", ClientAuth{ID: "public", Method: ClientAuthNone, FromHeader: true}, true},
		{"confidential with a wrong header secret", ClientAuth{ID: "confidential", Method: ClientAuthSecretBasic, Secret: "wrong", FromHeader: true}, false},
		{"confidential identified by the header only", ClientAuth{ID: "confidential", Method: ClientAuthNone, FromHeader: true}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, oerr := AuthenticateClient(t.Context(), s, logger, assertions, tc.auth)
			if !tc.ok {
				require.NotNil(t, oerr)
				require.Equal(t, oauth2.InvalidClient, oerr.Type)
				require.Equal(t, http.StatusUnauthorized, oerr.Status)
				// Every 401 carries a challenge (RFC 9110 §15.5.2).
				require.Equal(t, oauth2.BasicChallenge, oerr.WWWAuthenticate)
				return
			}
			require.Nil(t, oerr)
			require.Equal(t, tc.auth.ID, client.ID)
		})
	}
}

// fakeAssertions accepts, for each client ID, one assertion.
type fakeAssertions map[string]string

func (f fakeAssertions) VerifyClientAssertion(_ context.Context, clientID, assertion string) error {
	if want, ok := f[clientID]; ok && assertion == want {
		return nil
	}
	return errors.New("invalid assertion")
}

func TestAuthenticateClientWithoutAssertionVerifier(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	s := memory.New(logger)
	require.NoError(t, s.CreateClient(t.Context(), storage.Client{ID: "federated"}))
	_, oerr := AuthenticateClient(t.Context(), s, logger, nil, ClientAuth{ID: "federated", Method: ClientAuthJWTAssertion, Assertion: "jwt"})
	require.NotNil(t, oerr)
	require.Equal(t, oauth2.InvalidClient, oerr.Type)
}

// unavailableAssertions cannot verify any assertion now.
type unavailableAssertions struct{}

type unavailableError struct{}

func (unavailableError) Error() string     { return "keys unavailable" }
func (unavailableError) Unavailable() bool { return true }

func (unavailableAssertions) VerifyClientAssertion(context.Context, string, string) error {
	return fmt.Errorf("verify: %w", unavailableError{})
}

func TestAuthenticateClientAssertionUnavailable(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	s := memory.New(logger)
	require.NoError(t, s.CreateClient(t.Context(), storage.Client{ID: "federated"}))
	_, oerr := AuthenticateClient(t.Context(), s, logger, unavailableAssertions{}, ClientAuth{ID: "federated", Method: ClientAuthJWTAssertion, Assertion: "jwt"})
	require.NotNil(t, oerr)
	// Not invalid_client: the client must not discard its assertion.
	require.Equal(t, oauth2.ServerError, oerr.Type)
	require.Equal(t, http.StatusServiceUnavailable, oerr.Status)
	require.Positive(t, oerr.RetryAfter)
}

// foldingStorage finds clients by ID ignoring case, as some databases do.
type foldingStorage struct{ storage.Storage }

func (s foldingStorage) GetClient(ctx context.Context, id string) (storage.Client, error) {
	return s.Storage.GetClient(ctx, strings.ToLower(id))
}

func TestAuthenticateClientAssertionRequiresExactID(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	s := memory.New(logger)
	require.NoError(t, s.CreateClient(t.Context(), storage.Client{ID: "federated"}))
	// The verifier would accept the assertion for the client the storage
	// returns, but not for the ID that was sent.
	assertions := fakeAssertions{"federated": "jwt"}
	_, oerr := AuthenticateClient(t.Context(), foldingStorage{s}, logger, assertions, ClientAuth{ID: "FEDERATED", Method: ClientAuthJWTAssertion, Assertion: "jwt"})
	require.NotNil(t, oerr)
	require.Equal(t, oauth2.InvalidClient, oerr.Type)
}

func TestSecretAuth(t *testing.T) {
	require.Equal(t, ClientAuth{ID: "app", Method: ClientAuthNone}, SecretAuth("app", ""))
	require.Equal(t, ClientAuth{ID: "app", Method: ClientAuthSecretPost, Secret: "s"}, SecretAuth("app", "s"))
}

func TestAuthenticateClientRejectsShadowedCredentials(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	for _, stale := range []storage.Client{{ID: "app", Public: true}, {ID: "app", Secret: "old"}} {
		s := memory.New(logger)
		require.NoError(t, s.CreateClient(t.Context(), stale))
		db := foldingStorage{s}
		clients := storage.WithStaticClients(db, []storage.Client{{ID: "app", Name: "Federated app"}})
		_, err := clients.GetClient(t.Context(), "APP")
		require.ErrorIs(t, err, storage.ErrNotFound)
		for _, store := range []storage.Storage{db, clients} {
			_, oerr := AuthenticateClient(t.Context(), store, logger, nil, SecretAuth("APP", stale.Secret))
			require.NotNil(t, oerr)
			require.Equal(t, oauth2.InvalidClient, oerr.Type)
		}
	}
}

func TestSetClientChallenge(t *testing.T) {
	invalidClient := &oauth2.Error{Type: oauth2.InvalidClient, Status: http.StatusUnauthorized}
	tests := []struct {
		name          string
		authorization string
		oerr          *oauth2.Error
		wantChallenge string
	}{
		{"basic auth, invalid client", "Basic Yzpz", invalidClient, `Basic realm="dex"`},
		{"basic auth with lowercase scheme, invalid client", "basic Yzpz", invalidClient, `Basic realm="dex"`},
		{"malformed basic auth, invalid client", "Basic not-valid-base64", invalidClient, `Basic realm="dex"`},
		{"basic scheme without credentials, invalid client", "Basic", invalidClient, `Basic realm="dex"`},
		{"form auth, invalid client", "", invalidClient, ""},
		{"bearer auth, invalid client", "Bearer token", invalidClient, ""},
		{"basic auth, invalid client answered with 400", "Basic Yzpz", &oauth2.Error{Type: oauth2.InvalidClient, Status: http.StatusBadRequest}, ""},
		{"basic auth, invalid grant", "Basic Yzpz", &oauth2.Error{Type: oauth2.InvalidGrant, Status: http.StatusBadRequest}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader("client_id=c&client_secret=s"))
			if tc.authorization != "" {
				r.Header.Set("Authorization", tc.authorization)
			}
			w := httptest.NewRecorder()
			SetClientChallenge(w, r, tc.oerr)
			require.Equal(t, tc.wantChallenge, w.Header().Get("WWW-Authenticate"))
		})
	}
}

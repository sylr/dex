package grants

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/storage"
)

// ClientAuthMethod is how a request authenticates its client. The secret and
// none methods are named as in token_endpoint_auth_methods_supported.
type ClientAuthMethod string

const (
	// ClientAuthNone sends a client_id and no credential: only a public client
	// without a secret authenticates this way.
	ClientAuthNone ClientAuthMethod = "none"
	// ClientAuthSecretBasic sends the secret in the Authorization header.
	ClientAuthSecretBasic ClientAuthMethod = "client_secret_basic"
	// ClientAuthSecretPost sends the secret in the form.
	ClientAuthSecretPost ClientAuthMethod = "client_secret_post"
	// ClientAuthJWTAssertion sends a JWT as client_assertion (RFC 7521 §4.2).
	ClientAuthJWTAssertion ClientAuthMethod = "jwt_assertion"
)

// clientCredentialParams are the form parameters that carry client credentials.
// Each may appear at most once (RFC 6749 §3.2).
var clientCredentialParams = []string{"client_id", "client_secret", "client_assertion", "client_assertion_type"}

// ClientAuth is the client authentication a request carries.
type ClientAuth struct {
	ID        string
	Method    ClientAuthMethod
	Secret    string // client_secret_basic and client_secret_post
	Assertion string // jwt_assertion
	// FromHeader reports that the client was identified by an Authorization
	// header, so a failure must send the Basic challenge.
	FromHeader bool
}

// SecretAuth returns the authentication of a client that presented secret, or
// no credential when secret is empty.
func SecretAuth(id, secret string) ClientAuth {
	if secret == "" {
		return ClientAuth{ID: id, Method: ClientAuthNone}
	}
	return ClientAuth{ID: id, Method: ClientAuthSecretPost, Secret: secret}
}

// ClientCredentials returns the client authentication of a request, read from
// the Authorization header and from form, the parsed request body the endpoint
// reads its other parameters from. It refuses a request that uses more than one
// method (RFC 6749 §2.3), repeats a credential parameter, or sends an incomplete
// assertion.
func ClientCredentials(r *http.Request, form url.Values) (ClientAuth, *oauth2.Error) {
	for _, name := range clientCredentialParams {
		if len(form[name]) > 1 {
			return ClientAuth{}, invalidRequest("Parameter " + name + " is repeated.")
		}
	}

	// A parameter sent without a value counts as omitted (RFC 6749 §3.1).
	formID := form.Get("client_id")
	formSecret := form.Get("client_secret")
	assertion := form.Get("client_assertion")
	assertionType := form.Get("client_assertion_type")
	hasAssertion := assertion != "" || assertionType != ""

	// An Authorization header is a client authentication attempt even when it
	// is not usable Basic authentication: dex must not ignore it and read the
	// form instead.
	switch headers := r.Header.Values("Authorization"); len(headers) {
	case 0:
	case 1:
		if formSecret != "" || hasAssertion {
			return ClientAuth{}, invalidRequest("Only one client authentication method may be used.")
		}
		basicID, basicSecret, ok := r.BasicAuth()
		if !ok {
			return ClientAuth{}, &oauth2.Error{
				Type:            oauth2.InvalidClient,
				Description:     "Unsupported Authorization header.",
				Status:          http.StatusUnauthorized,
				WWWAuthenticate: oauth2.BasicChallenge,
			}
		}
		id, err := url.QueryUnescape(basicID)
		if err != nil {
			return ClientAuth{}, invalidRequest("client_id improperly encoded")
		}
		secret, err := url.QueryUnescape(basicSecret)
		if err != nil {
			return ClientAuth{}, invalidRequest("client_secret improperly encoded")
		}
		if formID != "" && formID != id {
			return ClientAuth{}, invalidRequest("client_id does not match the Authorization header.")
		}
		// Basic with an empty password identifies a client without
		// authenticating it, like a client_id in the form.
		if secret == "" {
			return ClientAuth{ID: id, Method: ClientAuthNone, FromHeader: true}, nil
		}
		return ClientAuth{ID: id, Method: ClientAuthSecretBasic, Secret: secret, FromHeader: true}, nil
	default:
		return ClientAuth{}, invalidRequest("Only one Authorization header may be sent.")
	}

	if hasAssertion {
		if formSecret != "" {
			return ClientAuth{}, invalidRequest("Only one client authentication method may be used.")
		}
		if assertion == "" || assertionType == "" {
			return ClientAuth{}, invalidRequest("client_assertion and client_assertion_type must be sent together.")
		}
		if assertionType != clientAssertionTypeJWTBearer {
			return ClientAuth{}, &oauth2.Error{Type: oauth2.InvalidClient, Description: "Unsupported client_assertion_type.", Status: http.StatusUnauthorized, WWWAuthenticate: oauth2.BasicChallenge}
		}
		// RFC 7521 makes client_id optional here, but dex needs it to find
		// which credentials the assertion is checked against.
		if formID == "" {
			return ClientAuth{}, invalidRequest("client_id is required with client_assertion.")
		}
		return ClientAuth{ID: formID, Method: ClientAuthJWTAssertion, Assertion: assertion}, nil
	}

	if formSecret != "" {
		return ClientAuth{ID: formID, Method: ClientAuthSecretPost, Secret: formSecret}, nil
	}
	return ClientAuth{ID: formID, Method: ClientAuthNone}, nil
}

const clientAssertionTypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

func invalidRequest(description string) *oauth2.Error {
	return &oauth2.Error{Type: oauth2.InvalidRequest, Description: description, Status: http.StatusBadRequest}
}

// ClientAssertionVerifier checks the client assertion of a client that
// authenticates with ClientAuthJWTAssertion.
type ClientAssertionVerifier interface {
	// VerifyClientAssertion returns an error, for the logs, unless assertion
	// authenticates the client.
	VerifyClientAssertion(ctx context.Context, clientID, assertion string) error
}

// AuthenticateClient looks the client up and checks the credential auth carries:
//   - none: only a public client without a secret;
//   - a secret: the client's secret, which must not be empty, compared in
//     constant time;
//   - an assertion: assertions, which is nil when no client accepts one,
//     must verify it.
func AuthenticateClient(ctx context.Context, s storage.Storage, logger *slog.Logger, assertions ClientAssertionVerifier, auth ClientAuth) (storage.Client, *oauth2.Error) {
	// A 401 carries a challenge (RFC 9110 §15.5.2), whatever the method:
	// RFC 6749 §5.2 requires it after an Authorization header, and dex has
	// always answered 401 to other failed authentications.
	invalidClient := &oauth2.Error{
		Type:            oauth2.InvalidClient,
		Description:     "Invalid client credentials.",
		Status:          http.StatusUnauthorized,
		WWWAuthenticate: oauth2.BasicChallenge,
	}

	if auth.ID == "" {
		logger.InfoContext(ctx, "missing client_id", "auth_method", auth.Method)
		return storage.Client{}, invalidClient
	}
	client, err := s.GetClient(ctx, auth.ID)
	if err != nil {
		if err != storage.ErrNotFound {
			logger.ErrorContext(ctx, "failed to get client", "err", err)
			return storage.Client{}, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
		}
		// The submitted ID may be anything, even a credential pasted by
		// mistake: log a fingerprint of it.
		logger.InfoContext(ctx, "unknown client", "client_id_sha256", fingerprint(auth.ID), "auth_method", auth.Method)
		return storage.Client{}, invalidClient
	}

	// A case-insensitive lookup can resolve an alias to an old database
	// record shadowed by a static client. Every method requires the exact ID.
	if client.ID != auth.ID {
		logger.InfoContext(ctx, "client ID mismatch", "client_id_sha256", fingerprint(auth.ID))
		return storage.Client{}, invalidClient
	}

	switch auth.Method {
	case ClientAuthNone:
		if client.Public && client.Secret == "" {
			return client, nil
		}
		logger.InfoContext(ctx, "missing client credentials", "client_id", client.ID)
	case ClientAuthSecretBasic, ClientAuthSecretPost:
		if client.Secret != "" && subtle.ConstantTimeCompare([]byte(client.Secret), []byte(auth.Secret)) == 1 {
			return client, nil
		}
		logger.InfoContext(ctx, "invalid client_secret", "client_id", client.ID, "auth_method", auth.Method)
	case ClientAuthJWTAssertion:
		if assertions == nil {
			logger.InfoContext(ctx, "client assertions are not supported", "client_id", client.ID)
			break
		}
		if err := assertions.VerifyClientAssertion(ctx, client.ID, auth.Assertion); err != nil {
			var unavailable interface{ Unavailable() bool }
			if errors.As(err, &unavailable) && unavailable.Unavailable() {
				// Not a refusal: the client should keep its assertion
				// and try again, not treat it as revoked.
				logger.WarnContext(ctx, "client assertion cannot be verified now", "client_id", client.ID, "err", err)
				return storage.Client{}, &oauth2.Error{
					Type:        oauth2.ServerError,
					Description: "The client assertion cannot be verified now.",
					Status:      http.StatusServiceUnavailable,
					RetryAfter:  assertionRetryAfter,
				}
			}
			logger.InfoContext(ctx, "invalid client assertion", "client_id", client.ID, "err", err)
			break
		}
		return client, nil
	default:
		logger.InfoContext(ctx, "unknown client authentication method", "client_id", client.ID, "auth_method", auth.Method)
	}
	return storage.Client{}, invalidClient
}

// assertionRetryAfter is the Retry-After of a 503 for an assertion that
// cannot be verified now.
const assertionRetryAfter = 30 * time.Second

// fingerprint returns a short hash of an untrusted value, to log it without
// its content.
func fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

// SetClientChallenge sets the WWW-Authenticate header that RFC 6749 §5.2
// requires on a 401 invalid_client response to a client that authenticated
// with the Authorization header. The challenge names the Basic scheme, the
// only one ClientCredentials reads from that header.
//
// It checks the scheme of the header rather than calling r.BasicAuth, so a
// malformed Basic header (one that does not decode) also gets the challenge.
func SetClientChallenge(w http.ResponseWriter, r *http.Request, oerr *oauth2.Error) {
	if oerr.Type != oauth2.InvalidClient || oerr.Status != http.StatusUnauthorized {
		return
	}
	scheme, _, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if strings.EqualFold(scheme, "Basic") {
		w.Header().Set("WWW-Authenticate", oauth2.BasicChallenge)
	}
}

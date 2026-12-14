// Package federation authenticates clients with JWTs issued by a trusted third
// party, such as Kubernetes projected service account tokens, sent as a
// client_assertion (RFC 7521, RFC 7523).
//
// Unlike RFC 7523 §3, the token's subject is not the client ID: it names the
// workload, for example system:serviceaccount:<namespace>:<name>, and the
// client's federated credentials say which issuer and subject may act as the
// client. The token's audience must be dex's issuer URL, and only it.
//
// Tokens are verified offline with the issuer's keys, never with a Kubernetes
// TokenReview, so a client may run in another cluster. A token is not single
// use: a projected token is sent until the kubelet replaces it.
package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"time"

	"github.com/go-jose/go-jose/v4"
)

const (
	// DefaultMaxTokenAge is how old a token may be when a credential does not
	// say. The kubelet replaces a projected token once it has lived 80% of
	// its lifetime, at most 24 hours: a default projected token, valid for an
	// hour, is replaced after 48 minutes.
	DefaultMaxTokenAge = time.Hour
	// maxMaxTokenAge bounds MaxTokenAge: the kubelet replaces a projected
	// token within a day, whatever its lifetime.
	maxMaxTokenAge = 7 * 24 * time.Hour
	// clockSkew is the difference tolerated between dex's clock and the
	// issuer's.
	clockSkew = 30 * time.Second
	// maxAssertionSize bounds the encoded assertion: a Kubernetes token is
	// about a kilobyte.
	maxAssertionSize = 16 << 10
	// maxLoggedClaim bounds the unverified claims quoted in errors.
	maxLoggedClaim = 128
)

// algorithms are the signature algorithms accepted: those Kubernetes uses.
var algorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256}

// Credential lets the workload with a subject, in tokens from an issuer, act
// as a client.
type Credential struct {
	// Issuer is the token's iss, exactly.
	Issuer string
	// Subject is the token's sub, exactly, for example
	// system:serviceaccount:<namespace>:<name>.
	Subject string
	// ServiceAccountUID, when set, must be the token's
	// kubernetes.io.serviceaccount.uid: a service account deleted and
	// recreated with the same name is then not trusted.
	ServiceAccountUID string

	// The issuer's keys come from JWKSFile, a JWKS document on disk; from
	// JWKSURL; or, when both are empty, from the jwks_uri that OpenID Connect
	// discovery of Issuer gives.
	JWKSURL  string
	JWKSFile string
	// CAFile holds the certificates that the discovery and JWKS URLs are
	// verified with, in place of the system's.
	CAFile string

	// MaxTokenAge is how long after its iat a token is accepted; zero means
	// DefaultMaxTokenAge. It bounds the use of a token whose expiry
	// kube-apiserver extended to a year. It must cover the time the kubelet
	// keeps a token, 80% of the projected expirationSeconds, and the time a
	// client caches it: raise it for projections longer than an hour.
	MaxTokenAge time.Duration
}

// Validate checks the credential's fields.
func (c Credential) Validate() error {
	switch {
	case c.Issuer == "":
		return errors.New("issuer is required")
	case c.Subject == "":
		return errors.New("subject is required")
	case c.JWKSURL != "" && c.JWKSFile != "":
		return errors.New("jwksURL and jwksFile are exclusive")
	case c.JWKSFile != "" && c.CAFile != "":
		return errors.New("caFile has no use with jwksFile")
	case c.MaxTokenAge < 0:
		return errors.New("maxTokenAge must not be negative")
	case c.MaxTokenAge > maxMaxTokenAge:
		return fmt.Errorf("maxTokenAge must not exceed %s", maxMaxTokenAge)
	}
	if c.JWKSURL != "" {
		if err := checkURL(c.JWKSURL); err != nil {
			return fmt.Errorf("jwksURL: %v", err)
		}
	}
	if c.JWKSURL == "" && c.JWKSFile == "" {
		if err := checkURL(c.Issuer); err != nil {
			return fmt.Errorf("issuer, used for discovery without jwksURL or jwksFile: %v", err)
		}
	}
	return nil
}

// Client is a client's federated credentials.
type Client struct {
	// Label names the client in errors, for example by its place in the
	// configuration: the client ID may come from the environment and must
	// not be printed.
	Label       string
	Credentials []Credential
}

// Config configures a Verifier.
type Config struct {
	// Audience is dex's issuer URL: the only audience accepted.
	Audience string
	// Clients maps client IDs to their federated credentials.
	Clients map[string]Client
	Logger  *slog.Logger
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
}

// Verifier verifies client assertions against the clients' federated
// credentials.
type Verifier struct {
	audience string
	now      func() time.Time
	logger   *slog.Logger
	clients  map[string][]credential
}

type credential struct {
	Credential
	keys *keySet
}

// sourceKey identifies a key source. Credentials with the same source share
// its keys.
type sourceKey struct {
	issuer, jwksURL, jwksFile, caFile string
}

// New returns a Verifier. It reads the JWKS and CA files, so that a mistake
// fails at startup; keys behind URLs are fetched when first needed.
func New(c Config) (*Verifier, error) {
	if c.Audience == "" {
		return nil, errors.New("federation: audience is required")
	}
	now := c.Now
	if now == nil {
		now = time.Now
	}
	logger := c.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	v := &Verifier{audience: c.Audience, now: now, logger: logger, clients: make(map[string][]credential, len(c.Clients))}
	sources := make(map[sourceKey]*keySet)
	for clientID, client := range c.Clients {
		// The client ID may come from the environment: never print it.
		label := client.Label
		if label == "" {
			label = "(unlabeled)"
		}
		seen := make(map[Credential]bool, len(client.Credentials))
		for i, cred := range client.Credentials {
			if err := cred.Validate(); err != nil {
				return nil, fmt.Errorf("federation: federatedCredentials[%d] of client %s: %v", i, label, err)
			}
			if seen[cred] {
				return nil, fmt.Errorf("federation: federatedCredentials[%d] of client %s is a duplicate", i, label)
			}
			seen[cred] = true
			if cred.MaxTokenAge == 0 {
				cred.MaxTokenAge = DefaultMaxTokenAge
			}
			key := sourceKey{cred.Issuer, cred.JWKSURL, cred.JWKSFile, cred.CAFile}
			keys, ok := sources[key]
			if !ok {
				var err error
				if keys, err = newKeySet(cred, now, logger); err != nil {
					return nil, fmt.Errorf("federation: federatedCredentials[%d] of client %s: %v", i, label, err)
				}
				sources[key] = keys
			}
			v.clients[clientID] = append(v.clients[clientID], credential{Credential: cred, keys: keys})
		}
	}
	return v, nil
}

func newKeySet(c Credential, now func() time.Time, logger *slog.Logger) (*keySet, error) {
	if c.JWKSFile != "" {
		// Read the file now, so that a mistake fails at startup.
		keys, err := fileKeys(c.JWKSFile)(context.Background())
		if err != nil {
			return nil, err
		}
		if len(keys) == 0 {
			return nil, fmt.Errorf("%s holds no RS256 or ES256 public signing key", c.JWKSFile)
		}
		return &keySet{
			name:   c.JWKSFile,
			fetch:  fileKeys(c.JWKSFile),
			now:    now,
			logger: logger,
			snap:   &snapshot{keys: keys, fetchedAt: now()},
		}, nil
	}
	client, err := newHTTPClient(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("caFile: %v", err)
	}
	if c.JWKSURL != "" {
		return &keySet{name: redactURL(c.JWKSURL), fetch: urlKeys(client, c.JWKSURL), now: now, logger: logger}, nil
	}
	return &keySet{name: redactURL(c.Issuer), fetch: discoveredKeys(client, c.Issuer), now: now, logger: logger}, nil
}

// claims are the claims of a client assertion that are checked, read by their
// exact names: encoding/json would match a struct field case-insensitively,
// letting a custom claim such as AUD stand for aud.
type claims struct {
	issuer, subject   string
	audience          json.RawMessage
	exp, iat, nbf     json.RawMessage
	serviceAccountUID string
}

func parseClaims(payload []byte) (claims, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(payload, &raw); err != nil {
		return claims{}, errors.New("malformed assertion claims")
	}
	var c claims
	if err := optionalString(raw["iss"], &c.issuer); err != nil {
		return claims{}, fmt.Errorf("assertion iss: %v", err)
	}
	if err := optionalString(raw["sub"], &c.subject); err != nil {
		return claims{}, fmt.Errorf("assertion sub: %v", err)
	}
	c.audience, c.exp, c.iat, c.nbf = raw["aud"], raw["exp"], raw["iat"], raw["nbf"]
	// kubernetes.io.serviceaccount.uid
	var k8s, sa map[string]json.RawMessage
	if r, ok := raw["kubernetes.io"]; ok && json.Unmarshal(r, &k8s) == nil {
		if r, ok := k8s["serviceaccount"]; ok && json.Unmarshal(r, &sa) == nil {
			_ = optionalString(sa["uid"], &c.serviceAccountUID)
		}
	}
	return c, nil
}

func optionalString(raw json.RawMessage, s *string) error {
	if raw == nil {
		return nil
	}
	if err := json.Unmarshal(raw, s); err != nil {
		return errors.New("not a string")
	}
	return nil
}

// clip shortens an unverified value quoted in an error.
func clip(s string) string {
	if len(s) > maxLoggedClaim {
		return fmt.Sprintf("%q...", s[:maxLoggedClaim])
	}
	return fmt.Sprintf("%q", s)
}

// VerifyClientAssertion checks that assertion authenticates the client: that
// one of its federated credentials names the token's issuer and subject, that
// the credential's issuer signed it, and that its claims are valid now. The
// error says why not, for the logs; it never holds the token.
func (v *Verifier) VerifyClientAssertion(ctx context.Context, clientID, assertion string) error {
	creds := v.clients[clientID]
	if len(creds) == 0 {
		return errors.New("the client has no federated credentials")
	}
	if len(assertion) > maxAssertionSize {
		return fmt.Errorf("assertion larger than %d bytes", maxAssertionSize)
	}
	jws, err := jose.ParseSignedCompact(assertion, algorithms)
	if err != nil {
		return errors.New("malformed assertion")
	}
	if len(jws.Signatures) != 1 {
		return errors.New("assertion must have one signature")
	}
	// The unverified claims only choose the credentials to verify with.
	unverified, err := parseClaims(jws.UnsafePayloadWithoutVerification())
	if err != nil {
		return err
	}

	var matching []credential
	for _, cred := range creds {
		if cred.Issuer == unverified.issuer && cred.Subject == unverified.subject {
			matching = append(matching, cred)
		}
	}
	if len(matching) == 0 {
		return fmt.Errorf("no federated credential of the client trusts issuer %s and subject %s", clip(unverified.issuer), clip(unverified.subject))
	}

	// Credentials that share issuer and subject are told apart by their
	// keys, for example the same service account in two clusters. Try the
	// keys each already holds first, so that one source that cannot be
	// reached does not delay the others.
	for _, cred := range matching {
		payload := cred.keys.verifyCached(jws)
		if payload != nil && v.checkClaims(cred.Credential, payload) == nil {
			return nil
		}
	}

	var errs []error
	for _, cred := range matching {
		payload, err := cred.keys.verify(ctx, jws)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			errs = append(errs, err)
			continue
		}
		if err := v.checkClaims(cred.Credential, payload); err != nil {
			errs = append(errs, err)
			continue
		}
		return nil
	}
	return errors.Join(errs...)
}

// checkClaims checks the verified payload against the credential.
func (v *Verifier) checkClaims(cred Credential, payload []byte) error {
	c, err := parseClaims(payload)
	if err != nil {
		return err
	}
	if c.issuer != cred.Issuer || c.subject != cred.Subject {
		return errors.New("issuer or subject changed between parses")
	}
	if err := v.checkAudience(c.audience); err != nil {
		return err
	}

	now := v.now()
	exp, err := numericDate("exp", c.exp)
	if err != nil {
		return err
	}
	iat, err := numericDate("iat", c.iat)
	if err != nil {
		return err
	}
	if !now.Before(exp.Add(clockSkew)) {
		return fmt.Errorf("assertion expired at %s", exp.UTC().Format(time.RFC3339))
	}
	if iat.After(now.Add(clockSkew)) {
		return fmt.Errorf("assertion issued in the future, at %s", iat.UTC().Format(time.RFC3339))
	}
	// MaxTokenAge is bounded by Validate, so the sum cannot overflow.
	if now.Sub(iat) > cred.MaxTokenAge+clockSkew {
		return fmt.Errorf("assertion issued at %s is older than %s", iat.UTC().Format(time.RFC3339), cred.MaxTokenAge)
	}
	if c.nbf != nil {
		nbf, err := numericDate("nbf", c.nbf)
		if err != nil {
			return err
		}
		if nbf.After(now.Add(clockSkew)) {
			return fmt.Errorf("assertion not valid before %s", nbf.UTC().Format(time.RFC3339))
		}
	}

	if cred.ServiceAccountUID != "" && c.serviceAccountUID != cred.ServiceAccountUID {
		return fmt.Errorf("assertion is for service account UID %s, want %q", clip(c.serviceAccountUID), cred.ServiceAccountUID)
	}
	return nil
}

// checkAudience requires the audience to be dex's issuer and nothing else: a
// token that is also meant for another service could have been replayed by
// it.
func (v *Verifier) checkAudience(raw json.RawMessage) error {
	if raw == nil {
		return errors.New("assertion has no audience")
	}
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		if one == v.audience {
			return nil
		}
		return fmt.Errorf("assertion audience is %s, want %q", clip(one), v.audience)
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return errors.New("assertion has no valid audience")
	}
	if len(many) == 1 && many[0] == v.audience {
		return nil
	}
	return fmt.Errorf("assertion has %d audiences, want only %q", len(many), v.audience)
}

// numericDate decodes a required NumericDate claim (RFC 7519 §2): a JSON
// number, not a string.
func numericDate(name string, raw json.RawMessage) (time.Time, error) {
	if raw == nil {
		return time.Time{}, fmt.Errorf("assertion has no %s", name)
	}
	if string(raw) == "null" {
		return time.Time{}, fmt.Errorf("assertion has an invalid %s", name)
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || math.IsNaN(f) || f < 0 || f > 1e11 {
		return time.Time{}, fmt.Errorf("assertion has an invalid %s", name)
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), nil
}

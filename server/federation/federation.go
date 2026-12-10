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
	"bytes"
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
	// clockSkew is the difference tolerated between dex's clock and the
	// issuer's.
	clockSkew = 30 * time.Second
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
	// kube-apiserver extended to a year.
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

// Config configures a Verifier.
type Config struct {
	// Audience is dex's issuer URL: the only audience accepted.
	Audience string
	// Clients maps client IDs to their federated credentials.
	Clients map[string][]Credential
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
	for clientID, creds := range c.Clients {
		seen := make(map[Credential]bool, len(creds))
		for i, cred := range creds {
			if err := cred.Validate(); err != nil {
				return nil, fmt.Errorf("federation: client %q: federatedCredentials[%d]: %v", clientID, i, err)
			}
			if seen[cred] {
				return nil, fmt.Errorf("federation: client %q: federatedCredentials[%d] is a duplicate", clientID, i)
			}
			seen[cred] = true
			if cred.MaxTokenAge == 0 {
				cred.MaxTokenAge = DefaultMaxTokenAge
			}
			key := sourceKey{cred.Issuer, cred.JWKSURL, cred.JWKSFile, cred.CAFile}
			keys, ok := sources[key]
			if !ok {
				var err error
				if keys, err = newKeySet(cred, now); err != nil {
					return nil, fmt.Errorf("federation: client %q: federatedCredentials[%d]: %v", clientID, i, err)
				}
				sources[key] = keys
			}
			v.clients[clientID] = append(v.clients[clientID], credential{Credential: cred, keys: keys})
		}
	}
	return v, nil
}

func newKeySet(c Credential, now func() time.Time) (*keySet, error) {
	if c.JWKSFile != "" {
		s := &keySet{name: c.JWKSFile, fetch: fileKeys(c.JWKSFile), now: now}
		if _, _, err := s.get(context.Background(), false); err != nil {
			return nil, err
		}
		return s, nil
	}
	client, err := newHTTPClient(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("caFile: %v", err)
	}
	if c.JWKSURL != "" {
		return &keySet{name: c.JWKSURL, fetch: urlKeys(client, c.JWKSURL), now: now}, nil
	}
	return &keySet{name: c.Issuer, fetch: discoveredKeys(client, c.Issuer), now: now}, nil
}

// HasCredentials reports whether a client has federated credentials.
func (v *Verifier) HasCredentials(clientID string) bool {
	return len(v.clients[clientID]) > 0
}

// claims are the claims of a client assertion that are checked.
type claims struct {
	Issuer     string          `json:"iss"`
	Subject    string          `json:"sub"`
	Audience   json.RawMessage `json:"aud"`
	Expiry     *json.Number    `json:"exp"`
	IssuedAt   *json.Number    `json:"iat"`
	NotBefore  *json.Number    `json:"nbf"`
	Kubernetes *struct {
		ServiceAccount *struct {
			UID string `json:"uid"`
		} `json:"serviceaccount"`
	} `json:"kubernetes.io"`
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
	jws, err := jose.ParseSignedCompact(assertion, algorithms)
	if err != nil {
		return fmt.Errorf("malformed assertion: %v", err)
	}
	if len(jws.Signatures) != 1 {
		return errors.New("assertion must have one signature")
	}
	// The unverified claims only choose the credentials to verify with.
	var unverified claims
	if err := json.Unmarshal(jws.UnsafePayloadWithoutVerification(), &unverified); err != nil {
		return fmt.Errorf("malformed assertion claims: %v", err)
	}

	var errs []error
	matched := false
	for _, cred := range creds {
		if cred.Issuer != unverified.Issuer || cred.Subject != unverified.Subject {
			continue
		}
		matched = true
		payload, err := cred.keys.verify(ctx, jws)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := v.checkClaims(cred.Credential, payload); err != nil {
			errs = append(errs, err)
			continue
		}
		return nil
	}
	if !matched {
		return fmt.Errorf("no federated credential of the client trusts issuer %q and subject %q", unverified.Issuer, unverified.Subject)
	}
	return errors.Join(errs...)
}

// checkClaims checks the verified payload against the credential.
func (v *Verifier) checkClaims(cred Credential, payload []byte) error {
	var c claims
	d := json.NewDecoder(bytes.NewReader(payload))
	d.UseNumber()
	if err := d.Decode(&c); err != nil {
		return fmt.Errorf("malformed assertion claims: %v", err)
	}
	if c.Issuer != cred.Issuer || c.Subject != cred.Subject {
		return errors.New("issuer or subject changed between parses")
	}
	if err := v.checkAudience(c.Audience); err != nil {
		return err
	}

	now := v.now()
	exp, err := numericDate("exp", c.Expiry)
	if err != nil {
		return err
	}
	iat, err := numericDate("iat", c.IssuedAt)
	if err != nil {
		return err
	}
	if !now.Before(exp.Add(clockSkew)) {
		return fmt.Errorf("assertion expired at %s", exp.UTC().Format(time.RFC3339))
	}
	if iat.After(now.Add(clockSkew)) {
		return fmt.Errorf("assertion issued in the future, at %s", iat.UTC().Format(time.RFC3339))
	}
	if now.Sub(iat) > cred.MaxTokenAge+clockSkew {
		return fmt.Errorf("assertion issued at %s is older than %s", iat.UTC().Format(time.RFC3339), cred.MaxTokenAge)
	}
	if c.NotBefore != nil {
		nbf, err := numericDate("nbf", c.NotBefore)
		if err != nil {
			return err
		}
		if nbf.After(now.Add(clockSkew)) {
			return fmt.Errorf("assertion not valid before %s", nbf.UTC().Format(time.RFC3339))
		}
	}

	if cred.ServiceAccountUID != "" {
		uid := ""
		if c.Kubernetes != nil && c.Kubernetes.ServiceAccount != nil {
			uid = c.Kubernetes.ServiceAccount.UID
		}
		if uid != cred.ServiceAccountUID {
			return fmt.Errorf("assertion is for service account UID %q, want %q", uid, cred.ServiceAccountUID)
		}
	}
	return nil
}

// checkAudience requires the audience to be dex's issuer and nothing else: a
// token that is also meant for another service could have been replayed by
// it.
func (v *Verifier) checkAudience(raw json.RawMessage) error {
	var one string
	if err := json.Unmarshal(raw, &one); err == nil {
		if one == v.audience {
			return nil
		}
		return fmt.Errorf("assertion audience is %q, want %q", one, v.audience)
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return errors.New("assertion has no valid audience")
	}
	if len(many) == 1 && many[0] == v.audience {
		return nil
	}
	return fmt.Errorf("assertion audiences are %q, want only %q", many, v.audience)
}

// numericDate decodes a required NumericDate claim (RFC 7519 §2).
func numericDate(name string, n *json.Number) (time.Time, error) {
	if n == nil {
		return time.Time{}, fmt.Errorf("assertion has no %s", name)
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || f < 0 || f > 1e11 {
		return time.Time{}, fmt.Errorf("assertion has an invalid %s", name)
	}
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(frac*1e9)), nil
}

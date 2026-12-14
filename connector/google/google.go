// Package google implements logging in through Google's OpenID Connect provider.
package google

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/auth/oauth2adapt"
	"cloud.google.com/go/compute/metadata"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/exp/slices"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/impersonate"
	"google.golang.org/api/option"

	"github.com/dexidp/dex/connector"
	pkg_groups "github.com/dexidp/dex/pkg/groups"
)

const (
	issuerURL                  = "https://accounts.google.com"
	wildcardDomainToAdminEmail = "*"
	defaultUniverseDomain      = "googleapis.com"
)

// Config holds configuration options for Google logins.
type Config struct {
	ClientID     string `json:"clientID"`
	ClientSecret string `json:"clientSecret"`
	RedirectURI  string `json:"redirectURI"`

	Scopes []string `json:"scopes"` // defaults to "profile" and "email"

	// Optional list of whitelisted domains
	// If this field is nonempty, only users from a listed domain will be allowed to log in
	HostedDomains []string `json:"hostedDomains"`

	// Optional list of whitelisted groups
	// If this field is nonempty, only users from a listed group will be allowed to log in
	Groups []string `json:"groups"`

	// Optional path to service account json
	// Used for Directory API lookups for both group admission and group claims.
	ServiceAccountFilePath string `json:"serviceAccountFilePath"`

	// Deprecated: Use DomainToAdminEmail
	AdminEmail string

	// Required if ServiceAccountFilePath
	// The map workspace domain to email of a GSuite super user which the service account will impersonate
	// when listing groups
	DomainToAdminEmail map[string]string

	// If this field is true, fetch direct group membership and transitive group membership
	FetchTransitiveGroupMembership bool `json:"fetchTransitiveGroupMembership"`

	// Optional list of additional Workspace domains to look groups up in when the admin
	// email for a member's domain is empty. Without an admin to impersonate, the Directory
	// API only returns groups of the domain named in the request, so by default only groups
	// of the member's own domain are found. Each listed domain costs one more Directory API
	// call per member lookup, transitive lookups included. Ignored with domain-wide delegation.
	GroupDomains []string `json:"groupDomains"`

	// Optional value for the prompt parameter, defaults to consent when offline_access
	// scope is requested
	PromptType *string `json:"promptType"`
}

// Open returns a connector which can be used to login users through Google.
func (c *Config) Open(id string, logger *slog.Logger) (conn connector.Connector, err error) {
	logger = logger.With(slog.Group("connector", "type", "google", "id", id))
	if c.AdminEmail != "" {
		logger.Warn(`use "domainToAdminEmail.*" option instead of "adminEmail"`, "deprecated", true)
		if c.DomainToAdminEmail == nil {
			c.DomainToAdminEmail = make(map[string]string)
		}

		c.DomainToAdminEmail[wildcardDomainToAdminEmail] = c.AdminEmail
	}
	if len(c.Groups) > 0 && len(c.DomainToAdminEmail) == 0 {
		return nil, errors.New("required groups need the domainToAdminEmail option to be configured")
	}
	ctx, cancel := context.WithCancel(context.Background())

	provider, err := oidc.NewProvider(ctx, issuerURL)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("failed to get provider: %v", err)
	}

	scopes := []string{oidc.ScopeOpenID}
	if len(c.Scopes) > 0 {
		scopes = append(scopes, c.Scopes...)
	} else {
		scopes = append(scopes, "profile", "email")
	}

	adminSrv := make(map[string]*admin.Service)

	// We know impersonation is required when using a service account credential
	// TODO: or is it?
	if len(c.DomainToAdminEmail) == 0 && c.ServiceAccountFilePath != "" {
		cancel()
		return nil, fmt.Errorf("directory service requires the domainToAdminEmail option to be configured")
	}

	if (len(c.DomainToAdminEmail) > 0) || slices.Contains(scopes, "groups") {
		for domain, adminEmail := range c.DomainToAdminEmail {
			srv, err := createDirectoryService(c.ServiceAccountFilePath, adminEmail, logger)
			if err != nil {
				cancel()
				return nil, fmt.Errorf("could not create directory service: %v", err)
			}

			adminSrv[domain] = srv
		}
	}

	for _, domain := range c.GroupDomains {
		if strings.TrimSpace(domain) == "" {
			cancel()
			return nil, errors.New("groupDomains must not contain an empty domain")
		}
	}

	promptType := "consent"
	if c.PromptType != nil {
		promptType = *c.PromptType
	}

	clientID := c.ClientID
	return &googleConnector{
		redirectURI: c.RedirectURI,
		oauth2Config: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: c.ClientSecret,
			Endpoint:     provider.Endpoint(),
			Scopes:       scopes,
			RedirectURL:  c.RedirectURI,
		},
		verifier: provider.Verifier(
			&oidc.Config{ClientID: clientID},
		),
		logger:                         logger,
		cancel:                         cancel,
		hostedDomains:                  c.HostedDomains,
		groupDomains:                   c.GroupDomains,
		groups:                         c.Groups,
		serviceAccountFilePath:         c.ServiceAccountFilePath,
		domainToAdminEmail:             c.DomainToAdminEmail,
		fetchTransitiveGroupMembership: c.FetchTransitiveGroupMembership,
		adminSrv:                       adminSrv,
		promptType:                     promptType,
	}, nil
}

var (
	_ connector.CallbackConnector = (*googleConnector)(nil)
	_ connector.RefreshConnector  = (*googleConnector)(nil)
)

type googleConnector struct {
	redirectURI                    string
	oauth2Config                   *oauth2.Config
	verifier                       *oidc.IDTokenVerifier
	cancel                         context.CancelFunc
	logger                         *slog.Logger
	hostedDomains                  []string
	groups                         []string
	serviceAccountFilePath         string
	domainToAdminEmail             map[string]string
	fetchTransitiveGroupMembership bool
	adminSrv                       map[string]*admin.Service
	promptType                     string
	groupDomains                   []string
}

func (c *googleConnector) Close() error {
	c.cancel()
	return nil
}

func (c *googleConnector) LoginURL(s connector.Scopes, callbackURL, state string) (string, []byte, error) {
	if c.redirectURI != callbackURL {
		return "", nil, fmt.Errorf("expected callback URL %q did not match the URL in the config %q", callbackURL, c.redirectURI)
	}

	var opts []oauth2.AuthCodeOption
	if len(c.hostedDomains) > 0 {
		preferredDomain := c.hostedDomains[0]
		if len(c.hostedDomains) > 1 {
			preferredDomain = "*"
		}
		opts = append(opts, oauth2.SetAuthURLParam("hd", preferredDomain))
	}

	if s.OfflineAccess {
		opts = append(opts, oauth2.AccessTypeOffline, oauth2.SetAuthURLParam("prompt", c.promptType))
	}

	return c.oauth2Config.AuthCodeURL(state, opts...), nil, nil
}

type oauth2Error struct {
	error            string
	errorDescription string
}

func (e *oauth2Error) Error() string {
	if e.errorDescription == "" {
		return e.error
	}
	return e.error + ": " + e.errorDescription
}

func (c *googleConnector) HandleCallback(s connector.Scopes, connData []byte, r *http.Request) (identity connector.Identity, err error) {
	q := r.URL.Query()
	if errType := q.Get("error"); errType != "" {
		return identity, &oauth2Error{errType, q.Get("error_description")}
	}
	token, err := c.oauth2Config.Exchange(r.Context(), q.Get("code"))
	if err != nil {
		return identity, fmt.Errorf("google: failed to get token: %v", err)
	}

	return c.createIdentity(r.Context(), identity, s, token)
}

func (c *googleConnector) Refresh(ctx context.Context, s connector.Scopes, identity connector.Identity) (connector.Identity, error) {
	t := &oauth2.Token{
		RefreshToken: string(identity.ConnectorData),
		Expiry:       time.Now().Add(-time.Hour),
	}
	token, err := c.oauth2Config.TokenSource(ctx, t).Token()
	if err != nil {
		return identity, fmt.Errorf("google: failed to get token: %w", err)
	}

	return c.createIdentity(ctx, identity, s, token)
}

func (c *googleConnector) createIdentity(ctx context.Context, identity connector.Identity, s connector.Scopes, token *oauth2.Token) (connector.Identity, error) {
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return identity, errors.New("google: no id_token in token response")
	}
	idToken, err := c.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return identity, fmt.Errorf("google: failed to verify ID Token: %v", err)
	}

	var claims struct {
		Username      string `json:"name"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
		HostedDomain  string `json:"hd"`
		Picture       string `json:"picture"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return identity, fmt.Errorf("oidc: failed to decode claims: %v", err)
	}

	// Google sometimes do not return username and other claims. It is correct, according to OIDC spec.
	// One option to solve this is to call the user endpoint, but Google throttles it more aggressive than
	// the token endpoint. For concurrent refreshes it is an unwanted behavior.
	// As a tradeoff, dex preserves previous username and preferred username if absent in the ide token
	// as a way to keep the claims and do not call the userinfo endpoint.
	if claims.Username == "" {
		claims.Username = identity.Username
	}
	if claims.Picture == "" {
		claims.Picture = identity.Picture
	}

	if len(c.hostedDomains) > 0 {
		found := false
		for _, domain := range c.hostedDomains {
			if claims.HostedDomain == domain {
				found = true
				break
			}
		}

		if !found {
			return identity, fmt.Errorf("oidc: unexpected hd claim %v", claims.HostedDomain)
		}
	}

	var groups []string
	// Group membership controls admission at login and refresh. The requested
	// scope only controls whether to return the memberships to the client.
	if len(c.groups) > 0 || (s.Groups && len(c.adminSrv) > 0) {
		checkedGroups := make(map[string]struct{})
		groups, err = c.getGroups(claims.Email, c.fetchTransitiveGroupMembership, checkedGroups)
		if err != nil {
			return identity, fmt.Errorf("google: could not retrieve groups: %v", err)
		}

		if len(c.groups) > 0 {
			groups = pkg_groups.Filter(groups, c.groups)
			if len(groups) == 0 {
				return identity, fmt.Errorf("google: user %q is not in any of the required groups", claims.Username)
			}
		}
		if !s.Groups {
			groups = nil
		}
	}

	identity = connector.Identity{
		UserID:        idToken.Subject,
		Username:      claims.Username,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Picture:       claims.Picture,
		ConnectorData: []byte(token.RefreshToken),
		Groups:        groups,
	}
	return identity, nil
}

// groupLookup is the Directory API client and the domains a group lookup queries.
type groupLookup struct {
	adminSrv *admin.Service
	// domains to filter on, one query each; none leaves the domain out of a single query.
	domains []string
}

// getGroups creates a connection to the admin directory service and lists
// all groups the user is a member of
func (c *googleConnector) getGroups(email string, fetchTransitiveGroupMembership bool, checkedGroups map[string]struct{}) ([]string, error) {
	// An empty userKey would not filter on a member: the Directory API could list every
	// group of the domain, which must never be granted to the user.
	if email == "" {
		return nil, errors.New("google: unable to look up groups: the user has no email")
	}
	return c.collectGroups(email, fetchTransitiveGroupMembership, checkedGroups, nil)
}

// collectGroups lists the groups email is a member of. inherited, when set, is the lookup
// of the member a transitive lookup started from.
func (c *googleConnector) collectGroups(email string, fetchTransitiveGroupMembership bool, checkedGroups map[string]struct{}, inherited *groupLookup) ([]string, error) {
	var userGroups []string

	lookup := inherited
	if lookup == nil {
		domain := c.extractDomainFromEmail(email)
		adminSrv, adminEmail, err := c.findAdminService(domain)
		if err != nil {
			return nil, err
		}

		// Without an admin to impersonate, the caller is a service account outside the
		// Workspace and the Directory API cannot infer the domain: it answers 404
		// "Domain not found" unless the domain is given explicitly, and then only returns
		// groups of that domain. Query the member's domain and the configured groupDomains,
		// and keep that identity and those domains for transitive lookups, so a chain that
		// crosses domains neither loses the member's domain nor needs a service per domain.
		// With domain-wide delegation the domain is left out so groups of every domain are
		// visible in a single query, and each group resolves its own admin as before.
		lookup = &groupLookup{adminSrv: adminSrv}
		if adminEmail == "" {
			lookup.domains = c.lookupDomains(domain)
			if len(lookup.domains) == 0 {
				return nil, fmt.Errorf("google: unable to look up the groups of %q: no domain to query", email)
			}
		}
	}
	var transitiveLookup *groupLookup
	queryDomains := lookup.domains
	if len(queryDomains) > 0 {
		transitiveLookup = lookup
	} else {
		queryDomains = []string{""}
	}

	for _, groupDomain := range queryDomains {
		groupsList := &admin.Groups{}
		for {
			call := lookup.adminSrv.Groups.List().UserKey(email).PageToken(groupsList.NextPageToken)
			if groupDomain != "" {
				call = call.Domain(groupDomain)
			}
			var err error
			groupsList, err = call.Do()
			if err != nil {
				return nil, fmt.Errorf("could not list groups: %v", err)
			}

			for _, group := range groupsList.Groups {
				// A group without an email can be neither claimed nor looked up: an empty
				// userKey would not filter on a member.
				if group.Email == "" {
					continue
				}
				if _, exists := checkedGroups[group.Email]; exists {
					continue
				}

				checkedGroups[group.Email] = struct{}{}
				// TODO (joelspeed): Make desired group key configurable
				userGroups = append(userGroups, group.Email)

				if !fetchTransitiveGroupMembership {
					continue
				}

				// collectGroups takes a user's email/alias as well as a group's email/alias
				transitiveGroups, err := c.collectGroups(group.Email, fetchTransitiveGroupMembership, checkedGroups, transitiveLookup)
				if err != nil {
					return nil, fmt.Errorf("could not list transitive groups: %v", err)
				}

				userGroups = append(userGroups, transitiveGroups...)
			}

			if groupsList.NextPageToken == "" {
				break
			}
		}
	}

	return userGroups, nil
}

// lookupDomains returns the domains to filter group lookups on when there is no admin to
// impersonate: the member's own domain followed by the configured groupDomains.
func (c *googleConnector) lookupDomains(memberDomain string) []string {
	var domains []string
	if memberDomain != wildcardDomainToAdminEmail && memberDomain != "" {
		domains = append(domains, memberDomain)
	}
	for _, domain := range c.groupDomains {
		if !slices.Contains(domains, domain) {
			domains = append(domains, domain)
		}
	}
	return domains
}

// findAdminService returns the directory service for the domain, falling back to the
// wildcard entry, along with the admin email it impersonates ("" when none).
func (c *googleConnector) findAdminService(domain string) (*admin.Service, string, error) {
	key := domain
	adminSrv, ok := c.adminSrv[key]
	if !ok {
		key = wildcardDomainToAdminEmail
		adminSrv, ok = c.adminSrv[key]
		c.logger.Debug("using wildcard admin email to fetch groups", "admin_email", c.domainToAdminEmail[key])
	}

	if !ok {
		return nil, "", fmt.Errorf("unable to find super admin email, domainToAdminEmail for domain: %s not set, %s is also empty", domain, wildcardDomainToAdminEmail)
	}

	return adminSrv, c.domainToAdminEmail[key], nil
}

// extracts the domain name from an email input. If the email is valid, it returns the domain name after the "@" symbol.
// However, in the case of a broken or invalid email, it returns a wildcard symbol.
func (c *googleConnector) extractDomainFromEmail(email string) string {
	at := strings.LastIndex(email, "@")
	if at >= 0 {
		_, domain := email[:at], email[at+1:]

		return domain
	}

	return wildcardDomainToAdminEmail
}

// createServiceWithMetadataServer creates a new service using metadata server.
// If an error occurs during the process, it is returned along with a nil service.
func createServiceWithMetadataServer(ctx context.Context, adminEmail string, logger *slog.Logger) (*admin.Service, error) {
	serviceAccountEmail, err := metadata.EmailWithContext(ctx, "default")
	logger.Info("discovered serviceAccountEmail", "email", serviceAccountEmail)

	if err != nil {
		return nil, fmt.Errorf("unable to get service account email from metadata server: %v", err)
	}

	config := impersonate.CredentialsConfig{
		TargetPrincipal: serviceAccountEmail,
		Scopes:          []string{admin.AdminDirectoryGroupReadonlyScope},
		Lifetime:        0,
		Subject:         adminEmail,
	}

	tokenSource, err := impersonate.CredentialsTokenSource(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("unable to impersonate with %s, error: %v", adminEmail, err)
	}

	return admin.NewService(ctx, option.WithHTTPClient(oauth2.NewClient(ctx, tokenSource)))
}

// createDirectoryService sets up super user impersonation and creates an admin client for calling
// the google admin api. If no serviceAccountFilePath is defined, the application default credential
// is used.
func createDirectoryService(serviceAccountFilePath, email string, logger *slog.Logger) (*admin.Service, error) {
	ctx := context.Background()

	var jsonCredentials []byte
	var err error

	params := google.CredentialsParams{
		Scopes: []string{admin.AdminDirectoryGroupReadonlyScope},
	}

	if serviceAccountFilePath == "" {
		logger.Warn("the application default credential is used since the service account file path is not used")
		defaultCreds, err := google.FindDefaultCredentialsWithParams(ctx, params)
		if err != nil {
			return nil, fmt.Errorf("failed to fetch application default credentials: %v", err)
		}
		if defaultCreds.JSON == nil {
			logger.Info("JSON is empty, using flow for GCE")
			return createServiceWithMetadataServer(ctx, email, logger)
		}
		jsonCredentials = defaultCreds.JSON
	} else {
		jsonCredentials, err = os.ReadFile(serviceAccountFilePath)
		if err != nil {
			return nil, fmt.Errorf("error reading credentials from file: %v", err)
		}
	}

	credType, err := credentialType(jsonCredentials)
	if err != nil {
		return nil, err
	}

	// For service_account credentials, JWTConfigFromJSON handles Subject (domain-wide delegation)
	// natively by signing JWTs with the private key.
	if credType == credentials.ServiceAccount {
		config, err := google.JWTConfigFromJSON(jsonCredentials, admin.AdminDirectoryGroupReadonlyScope)
		if err != nil {
			return nil, fmt.Errorf("unable to parse service account credentials: %v", err)
		}
		if email != "" {
			config.Subject = email
		}
		return admin.NewService(ctx, option.WithHTTPClient(config.Client(ctx)))
	}

	// Without an admin email there is no domain-wide delegation: the credentials call the
	// Directory API as their own identity, which needs a Workspace admin role (e.g. Groups
	// Reader) assigned to that identity. The credentials loader already performs the service
	// account impersonation step of workload identity federation, so no extra impersonation
	// hop (and no Service Account Token Creator grant) is needed.
	if email == "" {
		creds, err := loadCredentials(jsonCredentials, []string{admin.AdminDirectoryGroupReadonlyScope})
		if err != nil {
			return nil, err
		}
		logger.Info("no admin email to impersonate, using the credentials' own identity")
		opts, err := clientOptions(ctx, creds)
		if err != nil {
			return nil, err
		}
		return admin.NewService(ctx, opts...)
	}

	// For other credential types, the auth libraries do not support Subject (domain-wide
	// delegation). Use impersonate.CredentialsTokenSource, which signs the delegation JWT by
	// calling the signJwt API on the target service account.
	signer, targetPrincipal, delegates, err := delegationCredentials(jsonCredentials, credType)
	if err != nil {
		return nil, err
	}

	logger.Info("using service account impersonation for domain-wide delegation", "targetPrincipal", targetPrincipal)

	impConfig := impersonate.CredentialsConfig{
		TargetPrincipal: targetPrincipal,
		Scopes:          []string{admin.AdminDirectoryGroupReadonlyScope},
		Delegates:       delegates,
		Subject:         email,
	}

	signerOpts, err := clientOptions(ctx, signer)
	if err != nil {
		return nil, err
	}
	ts, err := impersonate.CredentialsTokenSource(ctx, impConfig, signerOpts...)
	if err != nil {
		return nil, fmt.Errorf("unable to create impersonated token source: %v", err)
	}

	// The Directory API calls carry the quota project of the credentials file (or of
	// GOOGLE_CLOUD_QUOTA_PROJECT), not the one of the signer's nested source credentials:
	// the delegated admin may not be allowed to use the latter.
	quotaProject, err := auth.NewCredentials(&auth.CredentialsOptions{
		TokenProvider: signer.TokenProvider,
		JSON:          jsonCredentials,
	}).QuotaProjectID(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve the credentials' quota project: %v", err)
	}
	opts := []option.ClientOption{option.WithTokenSource(ts)}
	if quotaProject != "" {
		opts = append(opts, option.WithQuotaProject(quotaProject))
	}
	return admin.NewService(ctx, opts...)
}

// credentialType returns the type of a credentials file. An OAuth client file (no type,
// "web" or "installed" keys) would need an interactive authorization flow: it is rejected
// here rather than failing on the first group lookup.
func credentialType(jsonCredentials []byte) (credentials.CredType, error) {
	var f struct {
		Type           string `json:"type"`
		UniverseDomain string `json:"universe_domain"`
	}
	if err := json.Unmarshal(jsonCredentials, &f); err != nil {
		return "", fmt.Errorf("unable to parse credentials: %v", err)
	}
	if f.Type == "" {
		return "", fmt.Errorf("unable to parse credentials: missing credential type, OAuth client files are not supported")
	}
	// The Directory API is only served from googleapis.com, and the token sources handed
	// to the API clients do not carry a universe: tokens of another universe would be
	// sent to the public endpoint.
	if f.UniverseDomain != "" && f.UniverseDomain != defaultUniverseDomain {
		return "", fmt.Errorf("unable to use credentials of universe %q: only %q is supported", f.UniverseDomain, defaultUniverseDomain)
	}
	return credentials.CredType(f.Type), nil
}

// loadCredentials resolves a credentials file of any type with cloud.google.com/go/auth,
// which, unlike golang.org/x/oauth2, supports X.509 certificate credential sources.
func loadCredentials(jsonCredentials []byte, scopes []string) (*auth.Credentials, error) {
	credType, err := credentialType(jsonCredentials)
	if err != nil {
		return nil, err
	}
	tokenURI, err := userTokenURI(jsonCredentials, credType)
	if err != nil {
		return nil, err
	}
	opts := &credentials.DetectOptions{Scopes: scopes, TokenURL: tokenURI}
	creds, err := credentials.NewCredentialsFromJSON(credType, jsonCredentials, opts)
	if err != nil {
		return nil, fmt.Errorf("unable to parse credentials: %v", err)
	}
	return creds, nil
}

// userTokenURI returns the refresh endpoint of authorized_user credentials, given directly
// or as the source of impersonated_service_account credentials. The loader takes it from
// its options, which it only applies to authorized_user credentials, not from the file.
func userTokenURI(jsonCredentials []byte, credType credentials.CredType) (string, error) {
	var f struct {
		Type              string          `json:"type"`
		TokenURI          string          `json:"token_uri"`
		SourceCredentials json.RawMessage `json:"source_credentials"`
	}
	if err := json.Unmarshal(jsonCredentials, &f); err != nil {
		return "", fmt.Errorf("unable to parse credentials: %v", err)
	}
	switch {
	case credType == credentials.AuthorizedUser:
		return f.TokenURI, nil
	case credType == credentials.ImpersonatedServiceAccount && len(f.SourceCredentials) > 0:
		sourceType, err := credentialType(f.SourceCredentials)
		if err != nil {
			return "", err
		}
		return userTokenURI(f.SourceCredentials, sourceType)
	}
	return "", nil
}

// clientOptions passes credentials to a Google API client as an oauth2.TokenSource, along
// with their quota project. option.WithAuthCredentials is not used: it is ignored, in favor
// of the ambient application default credentials, when the Google API client is switched
// back to its legacy auth transport.
func clientOptions(ctx context.Context, creds *auth.Credentials) ([]option.ClientOption, error) {
	opts := []option.ClientOption{option.WithTokenSource(oauth2adapt.TokenSourceFromTokenProvider(creds.TokenProvider))}
	quotaProject, err := creds.QuotaProjectID(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve the credentials' quota project: %v", err)
	}
	if quotaProject != "" {
		opts = append(opts, option.WithQuotaProject(quotaProject))
	}
	return opts, nil
}

// delegationCredentials returns the credentials that sign the domain-wide delegation JWT,
// the service account they sign for and the delegation chain between them.
//
// signJwt must be called by the principal the credentials impersonate from, not by the
// target service account: resolving the credentials as they are would impersonate the target
// first, and calling signJwt on a service account with its own token needs a grant of that
// account on itself. The impersonation step is left out so the source principal signs, which
// needs it to hold Service Account Token Creator on the target service account (or on the
// first delegate).
func delegationCredentials(jsonCredentials []byte, credType credentials.CredType) (*auth.Credentials, string, []string, error) {
	signerScopes := []string{"https://www.googleapis.com/auth/cloud-platform"}

	switch credType {
	case credentials.ExternalAccount:
		var extCred map[string]any
		if err := json.Unmarshal(jsonCredentials, &extCred); err != nil {
			return nil, "", nil, fmt.Errorf("unable to parse credentials: %v", err)
		}
		impersonationURL, _ := extCred["service_account_impersonation_url"].(string)
		targetPrincipal, err := extractServiceAccountEmail(impersonationURL)
		if err != nil {
			return nil, "", nil, fmt.Errorf("unable to extract service account from credentials: %v", err)
		}

		delete(extCred, "service_account_impersonation_url")
		delete(extCred, "service_account_impersonation")
		federatedJSON, err := json.Marshal(extCred)
		if err != nil {
			return nil, "", nil, fmt.Errorf("unable to encode credentials: %v", err)
		}
		creds, err := loadCredentials(federatedJSON, signerScopes)
		if err != nil {
			return nil, "", nil, err
		}
		return creds, targetPrincipal, nil, nil

	case credentials.ImpersonatedServiceAccount:
		var impCred struct {
			ServiceAccountImpersonationURL string          `json:"service_account_impersonation_url"`
			SourceCredentials              json.RawMessage `json:"source_credentials"`
			Delegates                      []string        `json:"delegates"`
			QuotaProjectID                 string          `json:"quota_project_id"`
		}
		if err := json.Unmarshal(jsonCredentials, &impCred); err != nil {
			return nil, "", nil, fmt.Errorf("unable to parse credentials: %v", err)
		}
		targetPrincipal, err := extractServiceAccountEmail(impCred.ServiceAccountImpersonationURL)
		if err != nil {
			return nil, "", nil, fmt.Errorf("unable to extract service account from credentials: %v", err)
		}
		if len(impCred.SourceCredentials) == 0 {
			return nil, "", nil, fmt.Errorf("unable to parse credentials: source_credentials is empty")
		}
		creds, err := loadCredentials(impCred.SourceCredentials, signerScopes)
		if err != nil {
			return nil, "", nil, err
		}
		// The quota project of the outer credentials applies to the calls they make.
		if impCred.QuotaProjectID != "" {
			// Resolved from the file, GOOGLE_CLOUD_QUOTA_PROJECT still takes precedence.
			creds = auth.NewCredentials(&auth.CredentialsOptions{
				TokenProvider: creds.TokenProvider,
				JSON:          jsonCredentials,
			})
		}
		// The impersonate package formats delegates itself: it expects bare emails.
		delegates := make([]string, len(impCred.Delegates))
		for i, delegate := range impCred.Delegates {
			delegates[i] = strings.TrimPrefix(delegate, "projects/-/serviceAccounts/")
		}
		return creds, targetPrincipal, delegates, nil

	case credentials.ServiceAccount, credentials.AuthorizedUser, credentials.GDCHServiceAccount, credentials.ExternalAccountAuthorizedUser:
		// Service account keys sign the delegation JWT themselves; the other types have no
		// service account to impersonate.
	}
	return nil, "", nil, fmt.Errorf("domain-wide delegation is not supported for %q credentials", credType)
}

// extractServiceAccountEmail extracts the service account email from a service account impersonation URL.
// The URL format is: https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/EMAIL:generateAccessToken
func extractServiceAccountEmail(impersonationURL string) (string, error) {
	if impersonationURL == "" {
		return "", fmt.Errorf("service_account_impersonation_url is empty in credentials")
	}

	u, err := url.Parse(impersonationURL)
	if err != nil {
		return "", fmt.Errorf("unable to parse service_account_impersonation_url: %v", err)
	}

	parts := strings.Split(u.EscapedPath(), "/")
	for i, part := range parts {
		if part == "serviceAccounts" && i+1 < len(parts) {
			sa, _, _ := strings.Cut(parts[i+1], ":")
			sa, err := url.PathUnescape(sa)
			if err != nil {
				return "", fmt.Errorf("unable to decode service account email: %v", err)
			}
			return sa, nil
		}
	}

	return "", fmt.Errorf("unable to extract service account email from URL: %s", impersonationURL)
}

package google

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	admin "google.golang.org/api/admin/directory/v1"
	"google.golang.org/api/option"

	"github.com/dexidp/dex/connector"
)

var (
	//			groups_0
	//		┌───────┤
	//  groups_2 groups_1
	//		│		├────────┐
	//		└──	 user_1	  user_2
	testGroups = map[string][]*admin.Group{
		"user_1@dexidp.com":   {{Email: "groups_2@dexidp.com"}, {Email: "groups_1@dexidp.com"}},
		"user_2@dexidp.com":   {{Email: "groups_1@dexidp.com"}},
		"groups_1@dexidp.com": {{Email: "groups_0@dexidp.com"}},
		"groups_2@dexidp.com": {{Email: "groups_0@dexidp.com"}},
		"groups_0@dexidp.com": {},
	}
	callCounter = make(map[string]int)
)

func testSetup() *httptest.Server {
	mux := http.NewServeMux()

	mux.HandleFunc("/admin/directory/v1/groups/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Content-Type", "application/json")
		userKey := r.URL.Query().Get("userKey")
		if groups, ok := testGroups[userKey]; ok {
			json.NewEncoder(w).Encode(admin.Groups{Groups: groups})
			callCounter[userKey]++
		}
	})

	return httptest.NewServer(mux)
}

func newConnector(config *Config) (*googleConnector, error) {
	log := slog.New(slog.DiscardHandler)
	conn, err := config.Open("id", log)
	if err != nil {
		return nil, err
	}

	googleConn, ok := conn.(*googleConnector)
	if !ok {
		return nil, fmt.Errorf("failed to convert to googleConnector")
	}
	return googleConn, nil
}

func tempServiceAccountKey() (string, error) {
	fd, err := os.CreateTemp("", "google_service_account_key")
	if err != nil {
		return "", err
	}
	defer fd.Close()
	err = json.NewEncoder(fd).Encode(map[string]string{
		"type":                 "service_account",
		"project_id":           "sample-project",
		"private_key_id":       "sample-key-id",
		"private_key":          "-----BEGIN PRIVATE KEY-----\nsample-key\n-----END PRIVATE KEY-----\n",
		"client_id":            "sample-client-id",
		"client_x509_cert_url": "localhost",
	})
	return fd.Name(), err
}

func TestOpen(t *testing.T) {
	ts := testSetup()
	defer ts.Close()

	type testCase struct {
		config      *Config
		expectedErr string

		// string to set in GOOGLE_APPLICATION_CREDENTIALS. As local development environments can
		// already contain ADC, test cases will be built upon this setting this env variable
		adc string
	}

	serviceAccountFilePath, err := tempServiceAccountKey()
	assert.Nil(t, err)

	for name, reference := range map[string]testCase{
		"missing_admin_email": {
			config: &Config{
				ClientID:               "testClient",
				ClientSecret:           "testSecret",
				RedirectURI:            ts.URL + "/callback",
				Scopes:                 []string{"openid", "groups"},
				ServiceAccountFilePath: serviceAccountFilePath,
			},
			expectedErr: "requires the domainToAdminEmail",
		},
		"service_account_key_not_found": {
			config: &Config{
				ClientID:               "testClient",
				ClientSecret:           "testSecret",
				RedirectURI:            ts.URL + "/callback",
				Scopes:                 []string{"openid", "groups"},
				DomainToAdminEmail:     map[string]string{"*": "foo@bar.com"},
				ServiceAccountFilePath: "not_found.json",
			},
			expectedErr: "error reading credentials",
		},
		"service_account_key_valid": {
			config: &Config{
				ClientID:               "testClient",
				ClientSecret:           "testSecret",
				RedirectURI:            ts.URL + "/callback",
				Scopes:                 []string{"openid", "groups"},
				DomainToAdminEmail:     map[string]string{"bar.com": "foo@bar.com"},
				ServiceAccountFilePath: serviceAccountFilePath,
			},
			expectedErr: "",
		},
		"adc": {
			config: &Config{
				ClientID:           "testClient",
				ClientSecret:       "testSecret",
				RedirectURI:        ts.URL + "/callback",
				Scopes:             []string{"openid", "groups"},
				DomainToAdminEmail: map[string]string{"*": "foo@bar.com"},
			},
			adc:         serviceAccountFilePath,
			expectedErr: "",
		},
		"adc_priority": {
			config: &Config{
				ClientID:               "testClient",
				ClientSecret:           "testSecret",
				RedirectURI:            ts.URL + "/callback",
				Scopes:                 []string{"openid", "groups"},
				DomainToAdminEmail:     map[string]string{"*": "foo@bar.com"},
				ServiceAccountFilePath: serviceAccountFilePath,
			},
			adc:         "/dev/null",
			expectedErr: "",
		},
	} {
		reference := reference
		t.Run(name, func(t *testing.T) {
			assert := assert.New(t)

			os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", reference.adc)
			conn, err := newConnector(reference.config)

			if reference.expectedErr == "" {
				assert.Nil(err)
				assert.NotNil(conn)
			} else {
				assert.ErrorContains(err, reference.expectedErr)
			}
		})
	}
}

func TestGetGroups(t *testing.T) {
	ts := testSetup()
	defer ts.Close()

	serviceAccountFilePath, err := tempServiceAccountKey()
	assert.Nil(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", serviceAccountFilePath)
	conn, err := newConnector(&Config{
		ClientID:           "testClient",
		ClientSecret:       "testSecret",
		RedirectURI:        ts.URL + "/callback",
		Scopes:             []string{"openid", "groups"},
		DomainToAdminEmail: map[string]string{"*": "admin@dexidp.com"},
	})
	assert.Nil(t, err)

	conn.adminSrv[wildcardDomainToAdminEmail], err = admin.NewService(context.Background(), option.WithoutAuthentication(), option.WithEndpoint(ts.URL))
	assert.Nil(t, err)
	type testCase struct {
		userKey                        string
		fetchTransitiveGroupMembership bool
		shouldErr                      bool
		expectedGroups                 []string
	}

	for name, testCase := range map[string]testCase{
		"user1_non_transitive_lookup": {
			userKey:                        "user_1@dexidp.com",
			fetchTransitiveGroupMembership: false,
			shouldErr:                      false,
			expectedGroups:                 []string{"groups_1@dexidp.com", "groups_2@dexidp.com"},
		},
		"user1_transitive_lookup": {
			userKey:                        "user_1@dexidp.com",
			fetchTransitiveGroupMembership: true,
			shouldErr:                      false,
			expectedGroups:                 []string{"groups_0@dexidp.com", "groups_1@dexidp.com", "groups_2@dexidp.com"},
		},
		"user2_non_transitive_lookup": {
			userKey:                        "user_2@dexidp.com",
			fetchTransitiveGroupMembership: false,
			shouldErr:                      false,
			expectedGroups:                 []string{"groups_1@dexidp.com"},
		},
		"user2_transitive_lookup": {
			userKey:                        "user_2@dexidp.com",
			fetchTransitiveGroupMembership: true,
			shouldErr:                      false,
			expectedGroups:                 []string{"groups_0@dexidp.com", "groups_1@dexidp.com"},
		},
	} {
		testCase := testCase
		callCounter = map[string]int{}
		t.Run(name, func(t *testing.T) {
			assert := assert.New(t)
			lookup := make(map[string]struct{})

			groups, err := conn.getGroups(testCase.userKey, testCase.fetchTransitiveGroupMembership, lookup)
			if testCase.shouldErr {
				assert.NotNil(err)
			} else {
				assert.Nil(err)
			}
			assert.ElementsMatch(testCase.expectedGroups, groups)
			t.Logf("[%s] Amount of API calls per userKey: %+v\n", t.Name(), callCounter)
		})
	}
}

func TestDomainToAdminEmailConfig(t *testing.T) {
	ts := testSetup()
	defer ts.Close()

	serviceAccountFilePath, err := tempServiceAccountKey()
	assert.Nil(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", serviceAccountFilePath)
	conn, err := newConnector(&Config{
		ClientID:           "testClient",
		ClientSecret:       "testSecret",
		RedirectURI:        ts.URL + "/callback",
		Scopes:             []string{"openid", "groups"},
		DomainToAdminEmail: map[string]string{"dexidp.com": "admin@dexidp.com"},
	})
	assert.Nil(t, err)

	conn.adminSrv["dexidp.com"], err = admin.NewService(context.Background(), option.WithoutAuthentication(), option.WithEndpoint(ts.URL))
	assert.Nil(t, err)
	type testCase struct {
		userKey     string
		expectedErr string
	}

	for name, testCase := range map[string]testCase{
		"correct_user_request": {
			userKey:     "user_1@dexidp.com",
			expectedErr: "",
		},
		"wrong_user_request": {
			userKey:     "user_1@foo.bar",
			expectedErr: "unable to find super admin email",
		},
		"wrong_connector_response": {
			userKey:     "user_1_foo.bar",
			expectedErr: "unable to find super admin email",
		},
	} {
		testCase := testCase
		callCounter = map[string]int{}
		t.Run(name, func(t *testing.T) {
			assert := assert.New(t)
			lookup := make(map[string]struct{})

			_, err := conn.getGroups(testCase.userKey, true, lookup)
			if testCase.expectedErr != "" {
				assert.ErrorContains(err, testCase.expectedErr)
			} else {
				assert.Nil(err)
			}
			t.Logf("[%s] Amount of API calls per userKey: %+v\n", t.Name(), callCounter)
		})
	}
}

var gceMetadataFlags = map[string]bool{
	"failOnEmailRequest": false,
}

func mockGCEMetadataServer() *httptest.Server {
	mux := http.NewServeMux()

	mux.HandleFunc("/computeMetadata/v1/instance/service-accounts/default/email", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Content-Type", "application/json")
		if gceMetadataFlags["failOnEmailRequest"] {
			w.WriteHeader(http.StatusBadRequest)
		}
		json.NewEncoder(w).Encode("my-service-account@example-project.iam.gserviceaccount.com")
	})
	mux.HandleFunc("/computeMetadata/v1/instance/service-accounts/default/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			AccessToken  string `json:"access_token"`
			ExpiresInSec int    `json:"expires_in"`
			TokenType    string `json:"token_type"`
		}{
			AccessToken:  "my-example.token",
			ExpiresInSec: 3600,
			TokenType:    "Bearer",
		})
	})

	return httptest.NewServer(mux)
}

func TestGCEWorkloadIdentity(t *testing.T) {
	ts := testSetup()
	defer ts.Close()

	metadataServer := mockGCEMetadataServer()
	defer metadataServer.Close()
	metadataServerHost := strings.Replace(metadataServer.URL, "http://", "", 1)

	os.Setenv("GCE_METADATA_HOST", metadataServerHost)
	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	os.Setenv("HOME", "/tmp")

	gceMetadataFlags["failOnEmailRequest"] = true
	_, err := newConnector(&Config{
		ClientID:           "testClient",
		ClientSecret:       "testSecret",
		RedirectURI:        ts.URL + "/callback",
		Scopes:             []string{"openid", "groups"},
		DomainToAdminEmail: map[string]string{"dexidp.com": "admin@dexidp.com"},
	})
	assert.Error(t, err)

	gceMetadataFlags["failOnEmailRequest"] = false
	conn, err := newConnector(&Config{
		ClientID:           "testClient",
		ClientSecret:       "testSecret",
		RedirectURI:        ts.URL + "/callback",
		Scopes:             []string{"openid", "groups"},
		DomainToAdminEmail: map[string]string{"dexidp.com": "admin@dexidp.com"},
	})
	assert.Nil(t, err)

	conn.adminSrv["dexidp.com"], err = admin.NewService(context.Background(), option.WithoutAuthentication(), option.WithEndpoint(ts.URL))
	assert.Nil(t, err)
	type testCase struct {
		userKey     string
		expectedErr string
	}

	for name, testCase := range map[string]testCase{
		"correct_user_request": {
			userKey:     "user_1@dexidp.com",
			expectedErr: "",
		},
		"wrong_user_request": {
			userKey:     "user_1@foo.bar",
			expectedErr: "unable to find super admin email",
		},
		"wrong_connector_response": {
			userKey:     "user_1_foo.bar",
			expectedErr: "unable to find super admin email",
		},
	} {
		t.Run(name, func(t *testing.T) {
			assert := assert.New(t)
			lookup := make(map[string]struct{})

			_, err := conn.getGroups(testCase.userKey, true, lookup)
			if testCase.expectedErr != "" {
				assert.ErrorContains(err, testCase.expectedErr)
			} else {
				assert.Nil(err)
			}
		})
	}
}

func TestExtractServiceAccountEmail(t *testing.T) {
	cases := []struct {
		name        string
		url         string
		expected    string
		expectedErr string
	}{
		{
			name:     "valid URL",
			url:      "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@my-project.iam.gserviceaccount.com:generateAccessToken",
			expected: "sa@my-project.iam.gserviceaccount.com",
		},
		{
			name:        "empty URL",
			url:         "",
			expectedErr: "service_account_impersonation_url is empty",
		},
		{
			name:        "URL without serviceAccounts segment",
			url:         "https://iamcredentials.googleapis.com/v1/projects/-/something/else",
			expectedErr: "unable to extract service account email",
		},
		{
			name:     "URL without generateAccessToken suffix",
			url:      "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@proj.iam.gserviceaccount.com",
			expected: "sa@proj.iam.gserviceaccount.com",
		},
		{
			name:     "URL-escaped email",
			url:      "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa%40proj.iam.gserviceaccount.com:generateAccessToken",
			expected: "sa@proj.iam.gserviceaccount.com",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			email, err := extractServiceAccountEmail(tc.url)
			if tc.expectedErr != "" {
				assert.ErrorContains(t, err, tc.expectedErr)
			} else {
				assert.Nil(t, err)
				assert.Equal(t, tc.expected, email)
			}
		})
	}
}

func tempExternalAccountCredential(impersonationURL string) (string, error) {
	fd, err := os.CreateTemp("", "google_external_account_cred")
	if err != nil {
		return "", err
	}
	defer fd.Close()
	err = json.NewEncoder(fd).Encode(map[string]interface{}{
		"type":                              "external_account",
		"audience":                          "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/providers/provider",
		"subject_token_type":                "urn:ietf:params:aws:token-type:aws4_request",
		"service_account_impersonation_url": impersonationURL,
		"token_url":                         "https://sts.googleapis.com/v1/token",
		"credential_source": map[string]interface{}{
			"environment_id":                 "aws1",
			"region_url":                     "http://169.254.169.254/latest/meta-data/placement/availability-zone",
			"url":                            "http://169.254.169.254/latest/meta-data/iam/security-credentials",
			"regional_cred_verification_url": "https://sts.{region}.amazonaws.com?Action=GetCallerIdentity&Version=2011-06-15",
		},
	})
	return fd.Name(), err
}

func TestOpenWithExternalAccount(t *testing.T) {
	ts := testSetup()
	defer ts.Close()

	impersonationURL := "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@my-project.iam.gserviceaccount.com:generateAccessToken"
	externalAccountFilePath, err := tempExternalAccountCredential(impersonationURL)
	assert.Nil(t, err)
	defer os.Remove(externalAccountFilePath)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", externalAccountFilePath)
	conn, err := newConnector(&Config{
		ClientID:           "testClient",
		ClientSecret:       "testSecret",
		RedirectURI:        ts.URL + "/callback",
		Scopes:             []string{"openid", "groups"},
		DomainToAdminEmail: map[string]string{"*": "admin@example.com"},
	})
	assert.Nil(t, err)
	assert.NotNil(t, conn)
}

// mockWorkloadIdentityFederation serves a fake Security Token Service and a fake IAM
// Credentials API. It counts the service account impersonations it serves.
func mockWorkloadIdentityFederation(impersonations *int) *httptest.Server {
	mux := http.NewServeMux()

	mux.HandleFunc("/sts/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token":      "federated-token",
			"issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
			"token_type":        "Bearer",
			"expires_in":        3600,
		})
	})
	mux.HandleFunc("/iamcredentials/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer federated-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		*impersonations++
		w.Header().Add("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"accessToken": "service-account-token",
			"expireTime":  "2999-01-01T00:00:00Z",
		})
	})

	return httptest.NewServer(mux)
}

func TestWorkloadIdentityFederationWithoutAdminEmail(t *testing.T) {
	for _, tc := range []struct{ useDefaultCredentials, legacyAuthTransport bool }{
		{useDefaultCredentials: true},
		{useDefaultCredentials: false},
		// The legacy transport ignores option.WithAuthCredentials and would fall back to
		// the ambient application default credentials.
		{useDefaultCredentials: false, legacyAuthTransport: true},
	} {
		useDefaultCredentials := tc.useDefaultCredentials
		name := "service account file path"
		if useDefaultCredentials {
			name = "application default credentials"
		}
		if tc.legacyAuthTransport {
			name += " with the legacy auth transport"
		}

		t.Run(name, func(t *testing.T) {
			if tc.legacyAuthTransport {
				t.Setenv("GOOGLE_API_GO_EXPERIMENTAL_DISABLE_NEW_AUTH_LIB", "true")
			}
			var impersonations int
			wif := mockWorkloadIdentityFederation(&impersonations)
			defer wif.Close()

			var authorization string
			directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				authorization = r.Header.Get("Authorization")
				// Like the real Directory API, a caller outside the Workspace must name the domain.
				if r.URL.Query().Get("domain") != "dexidp.com" {
					http.Error(w, `{"error":{"code":404,"message":"Domain not found."}}`, http.StatusNotFound)
					return
				}
				w.Header().Add("Content-Type", "application/json")
				json.NewEncoder(w).Encode(admin.Groups{Groups: testGroups[r.URL.Query().Get("userKey")]})
			}))
			defer directory.Close()

			dir := t.TempDir()
			subjectTokenFile := dir + "/token"
			assert.Nil(t, os.WriteFile(subjectTokenFile, []byte("kubernetes-service-account-token"), 0o600))

			credentials, err := json.Marshal(map[string]any{
				"type":                              "external_account",
				"audience":                          "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/provider",
				"subject_token_type":                "urn:ietf:params:oauth:token-type:jwt",
				"token_url":                         wif.URL + "/sts/token",
				"service_account_impersonation_url": wif.URL + "/iamcredentials/v1/projects/-/serviceAccounts/dex@example.iam.gserviceaccount.com:generateAccessToken",
				"credential_source":                 map[string]any{"file": subjectTokenFile},
			})
			assert.Nil(t, err)
			credentialsFile := dir + "/credentials.json"
			assert.Nil(t, os.WriteFile(credentialsFile, credentials, 0o600))

			config := &Config{
				ClientID:           "testClient",
				ClientSecret:       "testSecret",
				RedirectURI:        directory.URL + "/callback",
				Scopes:             []string{"openid", "groups"},
				DomainToAdminEmail: map[string]string{"*": ""},
			}
			if useDefaultCredentials {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credentialsFile)
			} else {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
				config.ServiceAccountFilePath = credentialsFile
			}

			conn, err := newConnector(config)
			if !assert.Nil(t, err) {
				return
			}
			conn.adminSrv["*"].BasePath = directory.URL + "/"

			groups, err := conn.getGroups("user_2@dexidp.com", false, make(map[string]struct{}))
			assert.Nil(t, err)
			assert.Equal(t, []string{"groups_1@dexidp.com"}, groups)
			// The Directory API is called with the service account token obtained through the
			// credential's own impersonation step, without a second impersonation of the same
			// service account.
			assert.Equal(t, "Bearer service-account-token", authorization)
			assert.Equal(t, 1, impersonations)
		})
	}
}

func TestGetGroupsDomainParameter(t *testing.T) {
	for name, tc := range map[string]struct {
		domainToAdminEmail map[string]string
		userKey            string
		expectedDomain     string
	}{
		"no admin email for the user's domain": {
			domainToAdminEmail: map[string]string{"dexidp.com": ""},
			userKey:            "user_1@dexidp.com",
			expectedDomain:     "dexidp.com",
		},
		"no admin email through the wildcard": {
			domainToAdminEmail: map[string]string{"*": ""},
			userKey:            "user_1@dexidp.com",
			expectedDomain:     "dexidp.com",
		},
		"domain-wide delegation": {
			domainToAdminEmail: map[string]string{"dexidp.com": "admin@dexidp.com"},
			userKey:            "user_1@dexidp.com",
			expectedDomain:     "",
		},
		"domain-wide delegation through the wildcard": {
			domainToAdminEmail: map[string]string{"*": "admin@dexidp.com"},
			userKey:            "user_1@dexidp.com",
			expectedDomain:     "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var domains []string
			directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				domains = append(domains, r.URL.Query().Get("domain"))
				w.Header().Add("Content-Type", "application/json")
				json.NewEncoder(w).Encode(admin.Groups{Groups: testGroups[r.URL.Query().Get("userKey")]})
			}))
			defer directory.Close()

			srv, err := admin.NewService(context.Background(), option.WithoutAuthentication(), option.WithEndpoint(directory.URL))
			if !assert.Nil(t, err) {
				return
			}
			conn := &googleConnector{
				logger:             slog.New(slog.DiscardHandler),
				domainToAdminEmail: tc.domainToAdminEmail,
				adminSrv:           map[string]*admin.Service{},
			}
			for domain := range tc.domainToAdminEmail {
				conn.adminSrv[domain] = srv
			}

			groups, err := conn.getGroups(tc.userKey, true, make(map[string]struct{}))
			assert.Nil(t, err)
			assert.ElementsMatch(t, []string{"groups_0@dexidp.com", "groups_1@dexidp.com", "groups_2@dexidp.com"}, groups)
			// Every call, transitive lookups included, carries the expected domain.
			assert.NotEmpty(t, domains)
			for _, domain := range domains {
				assert.Equal(t, tc.expectedDomain, domain)
			}
		})
	}
}

func TestPromptTypeConfig(t *testing.T) {
	promptTypeLogin := "login"
	cases := []struct {
		name                    string
		promptType              *string
		expectedPromptTypeValue string
	}{
		{
			name:                    "prompt type is nil",
			promptType:              nil,
			expectedPromptTypeValue: "consent",
		},
		{
			name:                    "prompt type is empty",
			promptType:              new(string),
			expectedPromptTypeValue: "",
		},
		{
			name:                    "prompt type is set",
			promptType:              &promptTypeLogin,
			expectedPromptTypeValue: "login",
		},
	}

	ts := testSetup()
	defer ts.Close()

	serviceAccountFilePath, err := tempServiceAccountKey()
	assert.Nil(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", serviceAccountFilePath)

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			conn, err := newConnector(&Config{
				ClientID:           "testClient",
				ClientSecret:       "testSecret",
				RedirectURI:        ts.URL + "/callback",
				Scopes:             []string{"openid", "groups", "offline_access"},
				DomainToAdminEmail: map[string]string{"dexidp.com": "admin@dexidp.com"},
				PromptType:         test.promptType,
			})

			assert.Nil(t, err)
			assert.Equal(t, test.expectedPromptTypeValue, conn.promptType)

			loginURL, _, err := conn.LoginURL(connector.Scopes{OfflineAccess: true}, ts.URL+"/callback", "state")
			assert.Nil(t, err)

			urlp, err := url.Parse(loginURL)
			assert.Nil(t, err)

			assert.Equal(t, test.expectedPromptTypeValue, urlp.Query().Get("prompt"))
		})
	}
}

// TestRefreshUpstreamRejection verifies that a refresh Google refuses, as it
// does for a suspended or deleted user, keeps Google's OAuth2 error, so the
// server can tell a rejected refresh token apart from other failures.
func TestRefreshUpstreamRejection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":             "invalid_grant",
			"error_description": "Bad Request",
		})
	}))
	defer ts.Close()

	conn := &googleConnector{
		oauth2Config: &oauth2.Config{
			ClientID:     "testClient",
			ClientSecret: "testSecret",
			Endpoint:     oauth2.Endpoint{TokenURL: ts.URL + "/token"},
		},
		logger: slog.New(slog.DiscardHandler),
	}

	_, err := conn.Refresh(t.Context(), connector.Scopes{OfflineAccess: true}, connector.Identity{
		ConnectorData: []byte("refresh-token"),
	})

	var retrieveErr *oauth2.RetrieveError
	require.ErrorAs(t, err, &retrieveErr)
	require.Equal(t, "invalid_grant", retrieveErr.ErrorCode)
}

func TestDelegationCredentialsExternalAccount(t *testing.T) {
	var impersonations int
	wif := mockWorkloadIdentityFederation(&impersonations)
	defer wif.Close()

	dir := t.TempDir()
	subjectTokenFile := dir + "/token"
	assert.Nil(t, os.WriteFile(subjectTokenFile, []byte("kubernetes-service-account-token"), 0o600))

	credentials, err := json.Marshal(map[string]any{
		"type":                              "external_account",
		"audience":                          "//iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/pool/providers/provider",
		"subject_token_type":                "urn:ietf:params:oauth:token-type:jwt",
		"token_url":                         wif.URL + "/sts/token",
		"service_account_impersonation_url": wif.URL + "/iamcredentials/v1/projects/-/serviceAccounts/dex@example.iam.gserviceaccount.com:generateAccessToken",
		"credential_source":                 map[string]any{"file": subjectTokenFile},
	})
	assert.Nil(t, err)

	creds, targetPrincipal, delegates, err := delegationCredentials(credentials, "external_account")
	if !assert.Nil(t, err) {
		return
	}
	assert.Equal(t, "dex@example.iam.gserviceaccount.com", targetPrincipal)
	assert.Empty(t, delegates)

	// The delegation JWT must be signed with the federated principal's token: resolving the
	// credentials must not impersonate the target service account first.
	token, err := creds.Token(context.Background())
	if !assert.Nil(t, err) {
		return
	}
	assert.Equal(t, "federated-token", token.Value)
	assert.Equal(t, 0, impersonations)
}

func TestOAuthClientCredentialsRejected(t *testing.T) {
	ts := testSetup()
	defer ts.Close()

	dir := t.TempDir()
	clientFile := dir + "/client.json"
	client, err := json.Marshal(map[string]any{
		"web": map[string]any{
			"client_id":     "id",
			"client_secret": "secret",
			"redirect_uris": []string{"http://localhost/callback"},
			"auth_uri":      "https://accounts.google.com/o/oauth2/auth",
			"token_uri":     "https://oauth2.googleapis.com/token",
		},
	})
	assert.Nil(t, err)
	assert.Nil(t, os.WriteFile(clientFile, client, 0o600))
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", clientFile)

	_, err = newConnector(&Config{
		ClientID:           "testClient",
		ClientSecret:       "testSecret",
		RedirectURI:        ts.URL + "/callback",
		Scopes:             []string{"openid", "groups"},
		DomainToAdminEmail: map[string]string{"*": ""},
	})
	assert.ErrorContains(t, err, "missing credential type")
}

func TestGetGroupsSecondaryDomainsWithoutAdminEmail(t *testing.T) {
	memberships := map[string]map[string][]*admin.Group{
		"primary.example": {
			"alice@primary.example": {{Email: "devs@primary.example"}},
		},
		"secondary.example": {
			"alice@primary.example": {{Email: "operators@secondary.example"}},
			"devs@primary.example":  {{Email: "all@secondary.example"}},
		},
	}
	// A chain that crosses back: operators@secondary.example is in a primary-domain group.
	memberships["primary.example"]["operators@secondary.example"] = []*admin.Group{{Email: "parent@primary.example"}}
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		groups, ok := memberships[r.URL.Query().Get("domain")]
		if !ok {
			http.Error(w, `{"error":{"code":404,"message":"Domain not found."}}`, http.StatusNotFound)
			return
		}
		w.Header().Add("Content-Type", "application/json")
		json.NewEncoder(w).Encode(admin.Groups{Groups: groups[r.URL.Query().Get("userKey")]})
	}))
	defer directory.Close()

	srv, err := admin.NewService(context.Background(), option.WithoutAuthentication(), option.WithEndpoint(directory.URL))
	if !assert.Nil(t, err) {
		return
	}
	conn := &googleConnector{
		logger: slog.New(slog.DiscardHandler),
		// other.example has its own admin: it must not be queried with this identity. There is
		// no entry for secondary.example: its groups are looked up with the member's service.
		domainToAdminEmail: map[string]string{"primary.example": "", "other.example": "admin@other.example"},
		adminSrv:           map[string]*admin.Service{"primary.example": srv, "other.example": srv},
		groupDomains:       []string{"secondary.example"},
	}

	groups, err := conn.getGroups("alice@primary.example", true, make(map[string]struct{}))
	assert.Nil(t, err)
	assert.ElementsMatch(t, []string{"devs@primary.example", "operators@secondary.example", "all@secondary.example", "parent@primary.example"}, groups)

	// Without groupDomains, only groups of the member's own domain are found.
	conn.groupDomains = nil
	groups, err = conn.getGroups("alice@primary.example", true, make(map[string]struct{}))
	assert.Nil(t, err)
	assert.ElementsMatch(t, []string{"devs@primary.example"}, groups)
}

func TestDelegationCredentialsImpersonatedServiceAccount(t *testing.T) {
	source, err := json.Marshal(map[string]string{
		"type":          "authorized_user",
		"client_id":     "id",
		"client_secret": "secret",
		"refresh_token": "refresh",
	})
	assert.Nil(t, err)

	creds, err := json.Marshal(map[string]any{
		"type":                              "impersonated_service_account",
		"service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
		"delegates":                         []string{"projects/-/serviceAccounts/hop@p.iam.gserviceaccount.com"},
		"source_credentials":                json.RawMessage(source),
	})
	assert.Nil(t, err)

	signer, targetPrincipal, delegates, err := delegationCredentials(creds, "impersonated_service_account")
	if !assert.Nil(t, err) {
		return
	}
	assert.NotNil(t, signer)
	assert.Equal(t, "target@p.iam.gserviceaccount.com", targetPrincipal)
	assert.Equal(t, []string{"hop@p.iam.gserviceaccount.com"}, delegates)
}

func TestDelegationCredentialsUnsupportedType(t *testing.T) {
	signer, _, _, err := delegationCredentials([]byte(`{"type":"authorized_user"}`), "authorized_user")
	assert.Nil(t, signer)
	assert.ErrorContains(t, err, "not supported")
}

func TestLoadCredentialsNestedAuthorizedUserTokenURI(t *testing.T) {
	var refreshes int
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		refreshes++
		w.Header().Add("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "user-token", "token_type": "Bearer", "expires_in": 3600})
	})
	mux.HandleFunc("/iamcredentials/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"accessToken": "service-account-token", "expireTime": "2999-01-01T00:00:00Z"})
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	creds, err := json.Marshal(map[string]any{
		"type":                              "impersonated_service_account",
		"service_account_impersonation_url": server.URL + "/iamcredentials/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken",
		"source_credentials": map[string]any{
			"type":          "authorized_user",
			"client_id":     "id",
			"client_secret": "secret",
			"refresh_token": "refresh",
			"token_uri":     server.URL + "/token",
		},
	})
	assert.Nil(t, err)

	loaded, err := loadCredentials(creds, []string{admin.AdminDirectoryGroupReadonlyScope})
	if !assert.Nil(t, err) {
		return
	}
	token, err := loaded.Token(context.Background())
	if !assert.Nil(t, err) {
		return
	}
	assert.Equal(t, "service-account-token", token.Value)
	assert.Equal(t, 1, refreshes)
}

func TestClientOptionsQuotaProject(t *testing.T) {
	// The environment overrides the quota project of the credentials.
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "")

	for name, tc := range map[string]struct {
		quotaProject string
		expected     int
	}{
		"with a quota project":    {quotaProject: "billing-project", expected: 2},
		"without a quota project": {expected: 1},
	} {
		t.Run(name, func(t *testing.T) {
			creds, err := json.Marshal(map[string]any{
				"type":             "authorized_user",
				"client_id":        "id",
				"client_secret":    "secret",
				"refresh_token":    "refresh",
				"quota_project_id": tc.quotaProject,
			})
			assert.Nil(t, err)
			loaded, err := loadCredentials(creds, []string{admin.AdminDirectoryGroupReadonlyScope})
			if !assert.Nil(t, err) {
				return
			}
			opts, err := clientOptions(context.Background(), loaded)
			assert.Nil(t, err)
			assert.Len(t, opts, tc.expected)
		})
	}
}

func TestDelegationCredentialsImpersonatedServiceAccountQuotaProject(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "")

	creds, err := json.Marshal(map[string]any{
		"type":                              "impersonated_service_account",
		"service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
		"quota_project_id":                  "billing-project",
		"source_credentials": map[string]any{
			"type":          "authorized_user",
			"client_id":     "id",
			"client_secret": "secret",
			"refresh_token": "refresh",
		},
	})
	assert.Nil(t, err)

	signer, _, _, err := delegationCredentials(creds, "impersonated_service_account")
	if !assert.Nil(t, err) {
		return
	}
	quotaProject, err := signer.QuotaProjectID(context.Background())
	assert.Nil(t, err)
	assert.Equal(t, "billing-project", quotaProject)
}

func TestGetGroupsInvalidEmailWithoutAdminEmail(t *testing.T) {
	srv, err := admin.NewService(context.Background(), option.WithoutAuthentication(), option.WithEndpoint("http://127.0.0.1:0"))
	if !assert.Nil(t, err) {
		return
	}
	conn := &googleConnector{
		logger:             slog.New(slog.DiscardHandler),
		domainToAdminEmail: map[string]string{"*": ""},
		adminSrv:           map[string]*admin.Service{"*": srv},
	}

	_, err = conn.getGroups("not-an-email", false, make(map[string]struct{}))
	assert.ErrorContains(t, err, "no domain to query")
}

func TestGetGroupsEmptyEmail(t *testing.T) {
	var requests int
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Add("Content-Type", "application/json")
		json.NewEncoder(w).Encode(admin.Groups{Groups: []*admin.Group{{Email: "everyone@secondary.example"}}})
	}))
	defer directory.Close()

	srv, err := admin.NewService(context.Background(), option.WithoutAuthentication(), option.WithEndpoint(directory.URL))
	if !assert.Nil(t, err) {
		return
	}
	conn := &googleConnector{
		logger:             slog.New(slog.DiscardHandler),
		domainToAdminEmail: map[string]string{"*": ""},
		adminSrv:           map[string]*admin.Service{"*": srv},
		groupDomains:       []string{"secondary.example"},
	}

	groups, err := conn.getGroups("", false, make(map[string]struct{}))
	assert.ErrorContains(t, err, "no email")
	assert.Empty(t, groups)
	assert.Equal(t, 0, requests)
}

func TestOpenRejectsBlankGroupDomain(t *testing.T) {
	ts := testSetup()
	defer ts.Close()

	_, err := newConnector(&Config{
		ClientID:     "testClient",
		ClientSecret: "testSecret",
		RedirectURI:  ts.URL + "/callback",
		Scopes:       []string{"openid", "groups"},
		GroupDomains: []string{"secondary.example", " "},
	})
	assert.ErrorContains(t, err, "empty domain")
}

func TestDelegationQuotaProjectEnvironmentPrecedence(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_QUOTA_PROJECT", "env-project")

	creds, err := json.Marshal(map[string]any{
		"type":                              "impersonated_service_account",
		"service_account_impersonation_url": "https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/target@p.iam.gserviceaccount.com:generateAccessToken",
		"quota_project_id":                  "billing-project",
		"source_credentials": map[string]any{
			"type":          "authorized_user",
			"client_id":     "id",
			"client_secret": "secret",
			"refresh_token": "refresh",
		},
	})
	assert.Nil(t, err)

	signer, _, _, err := delegationCredentials(creds, "impersonated_service_account")
	if !assert.Nil(t, err) {
		return
	}
	quotaProject, err := signer.QuotaProjectID(context.Background())
	assert.Nil(t, err)
	assert.Equal(t, "env-project", quotaProject)
}

func TestGetGroupsSkipsGroupWithoutEmail(t *testing.T) {
	var userKeys []string
	directory := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userKey := r.URL.Query().Get("userKey")
		userKeys = append(userKeys, userKey)
		var groups []*admin.Group
		if userKey == "user@dexidp.com" {
			groups = []*admin.Group{{Email: ""}, {Email: "devs@dexidp.com"}}
		}
		w.Header().Add("Content-Type", "application/json")
		json.NewEncoder(w).Encode(admin.Groups{Groups: groups})
	}))
	defer directory.Close()

	srv, err := admin.NewService(context.Background(), option.WithoutAuthentication(), option.WithEndpoint(directory.URL))
	if !assert.Nil(t, err) {
		return
	}
	conn := &googleConnector{
		logger:             slog.New(slog.DiscardHandler),
		domainToAdminEmail: map[string]string{"*": ""},
		adminSrv:           map[string]*admin.Service{"*": srv},
	}

	groups, err := conn.getGroups("user@dexidp.com", true, make(map[string]struct{}))
	assert.Nil(t, err)
	assert.Equal(t, []string{"devs@dexidp.com"}, groups)
	assert.NotContains(t, userKeys, "")
}

func TestCredentialTypeRejectsOtherUniverse(t *testing.T) {
	_, err := credentialType([]byte(`{"type":"external_account","universe_domain":"example.goog"}`))
	assert.ErrorContains(t, err, "universe")

	credType, err := credentialType([]byte(`{"type":"external_account","universe_domain":"googleapis.com"}`))
	assert.Nil(t, err)
	assert.Equal(t, "external_account", string(credType))

	// Nested source credentials are checked too.
	_, err = loadCredentials([]byte(`{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"type":"authorized_user","universe_domain":"example.goog"}}`), nil)
	assert.ErrorContains(t, err, "universe")
}

func TestRequiredGroupsIndependentOfScopes(t *testing.T) {
	const group = "groups_1@dexidp.com"
	_, err := newConnector(&Config{Groups: []string{group}})
	require.ErrorContains(t, err, "domainToAdminEmail")

	srv := testSetup()
	defer srv.Close()
	dir, err := admin.NewService(t.Context(), option.WithoutAuthentication(), option.WithEndpoint(srv.URL))
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{
		"iss": issuerURL, "sub": "user_2", "email": "user_2@dexidp.com", "email_verified": true,
		"aud": "test", "exp": time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	sig, err := signer.Sign(data)
	require.NoError(t, err)
	raw, err := sig.CompactSerialize()
	require.NoError(t, err)
	token := (&oauth2.Token{}).WithExtra(map[string]any{"id_token": raw})
	c := &googleConnector{
		logger:             slog.New(slog.DiscardHandler),
		domainToAdminEmail: map[string]string{"*": "admin@dexidp.com"},
		adminSrv:           map[string]*admin.Service{"*": dir},
		verifier: oidc.NewVerifier(issuerURL, &oidc.StaticKeySet{PublicKeys: []crypto.PublicKey{key.Public()}},
			&oidc.Config{ClientID: "test", SupportedSigningAlgs: []string{"ES256"}}),
	}
	for _, requestGroups := range []bool{false, true} {
		scopes := connector.Scopes{Groups: requestGroups}
		c.groups = []string{group}
		identity, err := c.createIdentity(t.Context(), connector.Identity{}, scopes, token)
		require.NoError(t, err)
		if requestGroups {
			require.Equal(t, []string{group}, identity.Groups)
		} else {
			require.Empty(t, identity.Groups)
		}

		// Refresh must check the current membership even with a previous identity.
		c.groups = []string{"groups_2@dexidp.com"}
		_, err = c.createIdentity(t.Context(), identity, scopes, token)
		require.ErrorContains(t, err, "not in any of the required groups")
	}
}

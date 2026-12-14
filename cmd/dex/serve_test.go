package main

import (
	"crypto/tls"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/server/federation"
	"github.com/dexidp/dex/server/grants"
	"github.com/dexidp/dex/storage"
)

func TestNewLogger(t *testing.T) {
	t.Run("JSON", func(t *testing.T) {
		logger, err := newLogger(slog.LevelInfo, "json", nil)
		require.NoError(t, err)
		require.NotEqual(t, (*slog.Logger)(nil), logger)
	})

	t.Run("Text", func(t *testing.T) {
		logger, err := newLogger(slog.LevelError, "text", nil)
		require.NoError(t, err)
		require.NotEqual(t, (*slog.Logger)(nil), logger)
	})

	t.Run("Unknown", func(t *testing.T) {
		logger, err := newLogger(slog.LevelError, "gofmt", nil)
		require.Error(t, err)
		require.Equal(t, "log format is not one of the supported values (json, text): gofmt", err.Error())
		require.Equal(t, (*slog.Logger)(nil), logger)
	})
}

func TestApplyWebTLSPreferences(t *testing.T) {
	defaultCiphers := []uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}

	t.Run("configured", func(t *testing.T) {
		cfg := &tls.Config{CipherSuites: defaultCiphers}
		err := applyWebTLSPreferences(cfg, Web{
			TLSCiphers:          []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
			TLSCurvePreferences: []string{"X25519"},
		})
		require.NoError(t, err)
		assert.Equal(t, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}, cfg.CipherSuites)
		assert.Equal(t, []tls.CurveID{tls.X25519}, cfg.CurvePreferences)
	})

	t.Run("not configured", func(t *testing.T) {
		cfg := &tls.Config{CipherSuites: defaultCiphers}
		require.NoError(t, applyWebTLSPreferences(cfg, Web{}))
		assert.Equal(t, defaultCiphers, cfg.CipherSuites)
		assert.Nil(t, cfg.CurvePreferences)
	})

	t.Run("invalid", func(t *testing.T) {
		cfg := &tls.Config{}
		err := applyWebTLSPreferences(cfg, Web{TLSCiphers: []string{"TLS_FAKE_CIPHER"}})
		assert.ErrorContains(t, err, `invalid TLS cipher suites: unsupported cipher suite "TLS_FAKE_CIPHER"`)
	})
}

func TestParseCurvePreferences(t *testing.T) {
	tests := []struct {
		name        string
		input       []string
		want        []tls.CurveID
		wantErr     bool
		errContains string
	}{
		{
			name:    "empty",
			input:   nil,
			want:    nil,
			wantErr: false,
		},
		{
			name:  "single valid curve",
			input: []string{"X25519"},
			want:  []tls.CurveID{tls.X25519},
		},
		{
			name:  "multiple valid curves",
			input: []string{"X25519", "CurveP256", "CurveP384", "CurveP521"},
			want: []tls.CurveID{
				tls.X25519,
				tls.CurveP256,
				tls.CurveP384,
				tls.CurveP521,
			},
		},
		{
			name:        "unknown curve",
			input:       []string{"X25519", "UnknownCurve"},
			want:        nil,
			wantErr:     true,
			errContains: `unknown curve: "UnknownCurve"`,
		},
		{
			name:        "unknown curve as first entry",
			input:       []string{"UnknownCurve"},
			want:        nil,
			wantErr:     true,
			errContains: `unknown curve: "UnknownCurve"`,
		},
		{
			name:        "unknown curve after valid curves",
			input:       []string{"CurveP256", "UnknownCurve", "CurveP384"},
			want:        nil,
			wantErr:     true,
			errContains: `unknown curve: "UnknownCurve"`,
		},
		{
			name:  "duplicate curves",
			input: []string{"CurveP256", "CurveP256", "X25519"},
			want: []tls.CurveID{
				tls.CurveP256,
				tls.CurveP256,
				tls.X25519,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCurvePreferences(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				assert.Contains(t, err.Error(), tt.errContains)
				if got != nil {
					t.Errorf("got curves = %v, want nil", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseCipherSuites(t *testing.T) {
	tests := []struct {
		name        string
		input       []string
		wantErr     bool
		errContains string
		validate    func(t *testing.T, got []uint16)
	}{
		{
			name:    "empty input",
			input:   []string{},
			wantErr: false,
			validate: func(t *testing.T, got []uint16) {
				assert.Empty(t, got)
			},
		},
		{
			name:    "single valid cipher",
			input:   []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
			wantErr: false,
			validate: func(t *testing.T, got []uint16) {
				require.Len(t, got, 1)
				assert.Equal(t, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, got[0])
			},
		},
		{
			name: "multiple valid ciphers",
			input: []string{
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
			},
			wantErr: false,
			validate: func(t *testing.T, got []uint16) {
				require.Len(t, got, 2)
				assert.Equal(t, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, got[0])
				assert.Equal(t, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, got[1])
			},
		},
		{
			name:    "insecure cipher",
			input:   []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
			wantErr: false,
			validate: func(t *testing.T, got []uint16) {
				require.Len(t, got, 1)
				assert.Equal(t, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA, got[0])
			},
		},
		{
			name:        "unsupported cipher",
			input:       []string{"TLS_FAKE_CIPHER"},
			wantErr:     true,
			errContains: `unsupported cipher suite "TLS_FAKE_CIPHER"`,
		},
		{
			name: "TLS 1.3 cipher",
			input: []string{
				"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
				"TLS_AES_256_GCM_SHA384",
			},
			wantErr:     true,
			errContains: `cipher suite "TLS_AES_256_GCM_SHA384" is TLS 1.3 only`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCipherSuites(tt.input)
			if tt.wantErr {
				require.Error(t, err)
				assert.True(t, strings.Contains(err.Error(), tt.errContains))
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			tt.validate(t, got)
		})
	}
}

func TestResolveStaticClients(t *testing.T) {
	const (
		idEnv     = "DEX_TEST_STATIC_CLIENT_ID"
		secretEnv = "DEX_TEST_STATIC_CLIENT_SECRET"
		unsetEnv  = "DEX_TEST_STATIC_CLIENT_UNSET"
		// Values read from the environment must never appear in errors.
		envID     = "sentinel-id-from-env"
		envSecret = "sentinel-secret-from-env"
	)
	t.Setenv(idEnv, envID)
	t.Setenv(secretEnv, envSecret)
	t.Setenv(unsetEnv, "")

	client := func(c storage.Client) staticClient { return staticClient{Client: c} }

	tests := []struct {
		name        string
		clients     []staticClient
		want        []storage.Client
		errContains string
	}{
		{
			name: "literal id and secret",
			clients: []staticClient{
				client(storage.Client{ID: "a", Name: "A", Secret: "s"}),
			},
			want: []storage.Client{{ID: "a", Name: "A", Secret: "s"}},
		},
		{
			name: "idEnv and secretEnv set",
			clients: []staticClient{
				client(storage.Client{IDEnv: idEnv, Name: "A", SecretEnv: secretEnv}),
			},
			want: []storage.Client{{ID: envID, IDEnv: idEnv, Name: "A", Secret: envSecret, SecretEnv: secretEnv}},
		},
		{
			name: "secretEnv unset",
			clients: []staticClient{
				client(storage.Client{ID: "a", Name: "A", SecretEnv: unsetEnv}),
			},
			errContains: `SecretEnv "` + unsetEnv + `" of client staticClients[0] (name "A", id "a") is unset or empty`,
		},
		{
			name: "secretEnv unset with idEnv",
			clients: []staticClient{
				client(storage.Client{ID: "a", Name: "A", Secret: "s"}),
				client(storage.Client{IDEnv: idEnv, Name: "B", SecretEnv: unsetEnv}),
			},
			errContains: `SecretEnv "` + unsetEnv + `" of client staticClients[1] (name "B", idEnv "` + idEnv + `") is unset or empty`,
		},
		{
			name: "idEnv unset",
			clients: []staticClient{
				client(storage.Client{IDEnv: unsetEnv, Name: "A", Secret: "s"}),
			},
			errContains: `IDEnv of client staticClients[0] (name "A", idEnv "` + unsetEnv + `") is unset or empty`,
		},
		{
			name: "missing name",
			clients: []staticClient{
				client(storage.Client{IDEnv: idEnv, Secret: "s"}),
			},
			errContains: `Name field is required for client staticClients[0] (idEnv "` + idEnv + `")`,
		},
		{
			name: "no secret",
			clients: []staticClient{
				client(storage.Client{ID: "a", Name: "A"}),
			},
			errContains: `Secret, SecretEnv or federatedCredentials field is required for client staticClients[0] (name "A", id "a")`,
		},
		{
			name: "no secret with idEnv",
			clients: []staticClient{
				client(storage.Client{IDEnv: idEnv, Name: "A"}),
			},
			errContains: `Secret, SecretEnv or federatedCredentials field is required for client staticClients[0] (name "A", idEnv "` + idEnv + `")`,
		},
		{
			name: "secret and secretEnv",
			clients: []staticClient{
				client(storage.Client{IDEnv: idEnv, Name: "A", Secret: "s", SecretEnv: secretEnv}),
			},
			errContains: `Secret and SecretEnv fields are exclusive for client staticClients[0] (name "A", idEnv "` + idEnv + `")`,
		},
		{
			name: "id and idEnv",
			clients: []staticClient{
				client(storage.Client{ID: "a", IDEnv: idEnv, Name: "A", Secret: "s"}),
			},
			errContains: `ID and IDEnv fields are exclusive for client staticClients[0] (name "A", id "a", idEnv "` + idEnv + `")`,
		},
		{
			name: "duplicate literal ids",
			clients: []staticClient{
				client(storage.Client{ID: "a", Name: "A", Secret: "s1"}),
				client(storage.Client{ID: "a", Name: "B", Secret: "s2"}),
			},
			errContains: `clients staticClients[0] (name "A", id "a") and staticClients[1] (name "B", id "a") have the same ID`,
		},
		{
			name: "duplicate ids via idEnv",
			clients: []staticClient{
				client(storage.Client{IDEnv: idEnv, Name: "A", Secret: "s1"}),
				client(storage.Client{ID: "b", Name: "B", Secret: "s2"}),
				client(storage.Client{IDEnv: idEnv, Name: "C", Secret: "s3"}),
			},
			errContains: `clients staticClients[0] (name "A", idEnv "` + idEnv + `") and staticClients[2] (name "C", idEnv "` + idEnv + `") have the same ID`,
		},
		{
			name: "literal id duplicated via idEnv",
			clients: []staticClient{
				client(storage.Client{ID: envID, Name: "A", Secret: "s1"}),
				client(storage.Client{IDEnv: idEnv, Name: "B", Secret: "s2"}),
			},
			// The literal id comes from the config file and may be printed;
			// the entry resolved from idEnv is named by its variable only.
			errContains: `clients staticClients[0] (name "A", id "` + envID + `") and staticClients[1] (name "B", idEnv "` + idEnv + `") have the same ID`,
		},
		{
			name: "public client without secret",
			clients: []staticClient{
				client(storage.Client{ID: "a", Name: "A", Public: true}),
			},
			want: []storage.Client{{ID: "a", Name: "A", Public: true}},
		},
		{
			name: "public client with unset secretEnv",
			clients: []staticClient{
				client(storage.Client{ID: "a", Name: "A", Public: true, SecretEnv: unsetEnv}),
			},
			errContains: `SecretEnv "` + unsetEnv + `" of client staticClients[0] (name "A", id "a") is unset or empty`,
		},
		{
			name: "public client with unset secretEnv and idEnv",
			clients: []staticClient{
				client(storage.Client{IDEnv: idEnv, Name: "A", Public: true, SecretEnv: unsetEnv}),
			},
			errContains: `SecretEnv "` + unsetEnv + `" of client staticClients[0] (name "A", idEnv "` + idEnv + `") is unset or empty`,
		},
		{
			name: "public client with secretEnv set",
			clients: []staticClient{
				client(storage.Client{IDEnv: idEnv, Name: "A", Public: true, SecretEnv: secretEnv}),
			},
			want: []storage.Client{{ID: envID, IDEnv: idEnv, Name: "A", Public: true, Secret: envSecret, SecretEnv: secretEnv}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			policies := make(map[string]grants.IDJAGPolicy)
			federated := make(map[string]federation.Client)
			got, err := resolveStaticClients(slog.New(slog.DiscardHandler), tt.clients, policies, federated)
			if tt.errContains != "" {
				require.ErrorContains(t, err, tt.errContains)
				assert.NotContains(t, err.Error(), envSecret)
				if !slices.ContainsFunc(tt.clients, func(c staticClient) bool { return c.ID == envID }) {
					assert.NotContains(t, err.Error(), envID)
				}
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}

	t.Run("idJAG policy keyed by resolved id", func(t *testing.T) {
		policies := make(map[string]grants.IDJAGPolicy)
		_, err := resolveStaticClients(slog.New(slog.DiscardHandler), []staticClient{{
			Client:      storage.Client{IDEnv: idEnv, Name: "A", Secret: "s"},
			IDJAGPolicy: &IDJAGPolicy{AllowedAudiences: []string{"aud"}},
		}}, policies, make(map[string]federation.Client))
		require.NoError(t, err)
		assert.Equal(t, map[string]grants.IDJAGPolicy{envID: {AllowedAudiences: []string{"aud"}}}, policies)
	})
}

func TestResolveFederatedStaticClients(t *testing.T) {
	const idEnv = "DEX_TEST_FEDERATED_CLIENT_ID"
	t.Setenv(idEnv, "env-id")
	cred := FederatedCredential{
		Issuer:      "https://kubernetes.default.svc.cluster.local",
		Subject:     "system:serviceaccount:auth:dex-a",
		JWKSURL:     "https://k8s.example.com/openid/v1/jwks",
		MaxTokenAge: "30m",
	}
	with := func(change func(*FederatedCredential)) []FederatedCredential {
		c := cred
		change(&c)
		return []FederatedCredential{c}
	}

	tests := []struct {
		name        string
		client      staticClient
		want        map[string]federation.Client
		errContains string
	}{
		{
			name:   "no secret needed",
			client: staticClient{Client: storage.Client{IDEnv: idEnv, Name: "A"}, FederatedCredentials: []FederatedCredential{cred}},
			want: map[string]federation.Client{"env-id": {
				Label: `staticClients[0] (name "A", idEnv "` + idEnv + `")`,
				Credentials: []federation.Credential{{
					Issuer:      cred.Issuer,
					Subject:     cred.Subject,
					JWKSURL:     cred.JWKSURL,
					MaxTokenAge: 30 * time.Minute,
				}},
			}},
		},
		{
			name:   "secret kept for a migration",
			client: staticClient{Client: storage.Client{ID: "a", Name: "A", Secret: "s"}, FederatedCredentials: with(func(c *FederatedCredential) { c.MaxTokenAge = "" })},
			want: map[string]federation.Client{"a": {
				Label: `staticClients[0] (name "A", id "a")`,
				Credentials: []federation.Credential{{
					Issuer:  cred.Issuer,
					Subject: cred.Subject,
					JWKSURL: cred.JWKSURL,
				}},
			}},
		},
		{
			name:        "public client",
			client:      staticClient{Client: storage.Client{ID: "a", Name: "A", Public: true}, FederatedCredentials: []FederatedCredential{cred}},
			errContains: `public client staticClients[0] (name "A", id "a") cannot have federatedCredentials`,
		},
		{
			name:        "no subject",
			client:      staticClient{Client: storage.Client{ID: "a", Name: "A"}, FederatedCredentials: with(func(c *FederatedCredential) { c.Subject = "" })},
			errContains: `federatedCredentials[0] of client staticClients[0] (name "A", id "a"): subject is required`,
		},
		{
			name:        "bad maxTokenAge",
			client:      staticClient{Client: storage.Client{ID: "a", Name: "A"}, FederatedCredentials: with(func(c *FederatedCredential) { c.MaxTokenAge = "soon" })},
			errContains: "maxTokenAge",
		},
		{
			name:        "zero maxTokenAge",
			client:      staticClient{Client: storage.Client{ID: "a", Name: "A"}, FederatedCredentials: with(func(c *FederatedCredential) { c.MaxTokenAge = "0s" })},
			errContains: "maxTokenAge must be positive",
		},
		{
			name:        "neither secret nor federated credentials",
			client:      staticClient{Client: storage.Client{ID: "a", Name: "A"}},
			errContains: "Secret, SecretEnv or federatedCredentials field is required",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			federated := make(map[string]federation.Client)
			_, err := resolveStaticClients(slog.New(slog.DiscardHandler), []staticClient{tt.client}, make(map[string]grants.IDJAGPolicy), federated)
			if tt.errContains != "" {
				require.ErrorContains(t, err, tt.errContains)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, federated)
		})
	}
}

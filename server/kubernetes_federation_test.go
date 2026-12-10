package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ghodss/yaml"
	"github.com/stretchr/testify/require"

	"github.com/dexidp/dex/connector"
	"github.com/dexidp/dex/connector/oidc"
	"github.com/dexidp/dex/server/federation"
	"github.com/dexidp/dex/storage"
)

// kubeconfigPathVariable names the kubeconfig of the cluster the Kubernetes
// tests run against, as for the Kubernetes storage tests.
const kubeconfigPathVariable = "DEX_KUBERNETES_CONFIG_PATH"

// TestKubernetesFederation authenticates clients with service account tokens
// that a real API server issues, through the TokenRequest API: no pod runs,
// and dex runs in the test, out of the cluster, so the cluster's keys are
// checked offline as they would be from another cluster.
func TestKubernetesFederation(t *testing.T) {
	kube := newKubeAPI(t)
	issuer := kube.issuer(t)
	jwksFile := filepath.Join(t.TempDir(), "jwks.json")
	require.NoError(t, os.WriteFile(jwksFile, kube.get(t, "/openid/v1/jwks"), 0o600))

	name := "dex-federation-" + strings.ToLower(rand.Text()[:8])
	subject := "system:serviceaccount:default:" + name
	uid := kube.createServiceAccount(t, name)

	t.Run("client credentials", func(t *testing.T) {
		dex := newFederatedDex(t, "reporting", nil, federation.Credential{
			Issuer: issuer, Subject: subject, ServiceAccountUID: uid, JWKSFile: jwksFile,
		})
		require.Equal(t, http.StatusOK, clientCredentials(t, dex, "reporting", kube.token(t, name, dex.issuerURL.String(), 600)))
		require.Equal(t, http.StatusUnauthorized, clientCredentials(t, dex, "reporting", kube.token(t, name, "https://api.example.com", 600)),
			"token for another audience")
	})

	t.Run("jwksURL with caFile", func(t *testing.T) {
		// It opens the cluster's keys to anonymous clients while it runs.
		if !kube.disposable() {
			t.Skip("the API server is not on a loopback address: not a disposable cluster")
		}
		kube.allowAnonymousIssuerDiscovery(t)
		dex := newFederatedDex(t, "reporting", nil, federation.Credential{
			Issuer: issuer, Subject: subject, JWKSURL: kube.server + "/openid/v1/jwks", CAFile: kube.caFile(t),
		})
		require.Equal(t, http.StatusOK, clientCredentials(t, dex, "reporting", kube.token(t, name, dex.issuerURL.String(), 600)))
	})

	t.Run("another cluster's keys", func(t *testing.T) {
		// A cluster with the same issuer and subject but its own keys: the
		// default kubeadm issuer is the same in every cluster.
		otherKeys := filepath.Join(t.TempDir(), "other-jwks.json")
		require.NoError(t, os.WriteFile(otherKeys, otherClusterJWKS(t), 0o600))
		dex := newFederatedDex(t, "reporting", nil, federation.Credential{
			Issuer: issuer, Subject: subject, JWKSFile: otherKeys,
		})
		require.Equal(t, http.StatusUnauthorized, clientCredentials(t, dex, "reporting", kube.token(t, name, dex.issuerURL.String(), 600)))
	})

	t.Run("token lifetime is not extended", func(t *testing.T) {
		// kube-apiserver extends to a year the Pod-bound tokens the kubelet
		// requests for 3607 seconds, but only for its own audiences: a token
		// for dex keeps its lifetime, within the default maxTokenAge's reach.
		pod, podUID := kube.createPod(t, name)
		lifetime := func(audience string) int64 {
			var claims struct {
				IssuedAt int64 `json:"iat"`
				Expiry   int64 `json:"exp"`
			}
			token := kube.boundToken(t, name, audience, 3607, pod, podUID)
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(payload, &claims))
			return claims.Expiry - claims.IssuedAt
		}
		// The control: the API server's own audience is extended, unless the
		// cluster turned the extension off.
		if lifetime(issuer) == 3607 {
			t.Skip("the API server does not extend token expiration")
		}
		require.Equal(t, int64(3607), lifetime("https://dex.example.com"))
	})

	t.Run("dex connector", func(t *testing.T) {
		testDexConnector(t, kube, name, federation.Credential{Issuer: issuer, Subject: subject, ServiceAccountUID: uid, JWKSFile: jwksFile})
	})

	// Last: it replaces the service account.
	t.Run("recreated service account", func(t *testing.T) {
		kube.deleteServiceAccount(t, name)
		newUID := kube.createServiceAccount(t, name)
		require.NotEqual(t, uid, newUID)
		dex := newFederatedDex(t, "reporting", nil, federation.Credential{
			Issuer: issuer, Subject: subject, ServiceAccountUID: uid, JWKSFile: jwksFile,
		})
		require.Equal(t, http.StatusUnauthorized, clientCredentials(t, dex, "reporting", kube.token(t, name, dex.issuerURL.String(), 600)),
			"token of a service account recreated with the same name")
	})
}

// testDexConnector logs in through dex A's oidc connector to dex B, the
// connector authenticating to dex B with a service account token, then
// refreshes.
func testDexConnector(t *testing.T, kube *kubeAPI, name string, cred federation.Credential) {
	callbacks := make(chan *url.URL, 1)
	callback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callbacks <- r.URL
	}))
	t.Cleanup(callback.Close)
	redirectURI := callback.URL + "/callback"

	dexB := newFederatedDex(t, "dex-a", []string{redirectURI}, cred)
	tokenFile := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(tokenFile, []byte(kube.token(t, name, dexB.issuerURL.String(), 600)), 0o600))

	conn, err := (&oidc.Config{
		Issuer:          dexB.issuerURL.String(),
		ClientID:        "dex-a",
		ClientAssertion: tokenFile,
		RedirectURI:     redirectURI,
		Scopes:          []string{"profile", "email", "offline_access"},
		// No consent prompt: dex B would show its approval page.
		PromptType: new(""),
	}).Open("dex-b", slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	oidcConn := conn.(connector.CallbackConnector)
	scopes := connector.Scopes{OfflineAccess: true}

	loginURL, connData, err := oidcConn.LoginURL(scopes, redirectURI, "state")
	require.NoError(t, err)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	resp, err := (&http.Client{Jar: jar}).Get(loginURL)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var got *url.URL
	select {
	case got = <-callbacks:
	default:
		t.Fatalf("login did not reach the callback: %s: %s", resp.Status, body)
	}

	identity, err := oidcConn.HandleCallback(scopes, connData, httptest.NewRequest(http.MethodGet, got.String(), nil))
	require.NoError(t, err, "code exchange with the client assertion")
	require.NotEmpty(t, identity.Email)

	refreshed, err := conn.(connector.RefreshConnector).Refresh(t.Context(), scopes, identity)
	require.NoError(t, err, "refresh with the client assertion")
	require.Equal(t, identity.UserID, refreshed.UserID)
}

// newFederatedDex starts dex with a static client authenticated by a
// federated credential.
func newFederatedDex(t *testing.T, clientID string, redirectURIs []string, cred federation.Credential) *Server {
	httpServer, s := newTestServer(t, func(c *Config) {
		c.Now = time.Now
		verifier, err := federation.New(federation.Config{
			Audience: c.Issuer,
			Clients:  map[string]federation.Client{clientID: {Credentials: []federation.Credential{cred}}},
		})
		require.NoError(t, err)
		c.ClientAssertions = verifier
	})
	t.Cleanup(httpServer.Close)
	require.NoError(t, s.storage.CreateClient(t.Context(), storage.Client{ID: clientID, Name: clientID, RedirectURIs: redirectURIs}))
	return s
}

// clientCredentials asks dex for a token with the client credentials grant,
// authenticating with a client assertion, and returns the response status.
func clientCredentials(t *testing.T, s *Server, clientID, assertion string) int {
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {clientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
	}
	req := httptest.NewRequest(http.MethodPost, s.issuerURL.String()+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	return rr.Code
}

// otherClusterJWKS returns the public keys of a cluster that is not the
// test's: one key under each key ID of the test cluster, so that tokens are
// checked against a key of their ID.
func otherClusterJWKS(t *testing.T) []byte {
	t.Helper()
	kube := newKubeAPI(t)
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	require.NoError(t, json.Unmarshal(kube.get(t, "/openid/v1/jwks"), &set))
	for _, key := range set.Keys {
		other := rsaJWK(t)
		key["n"], key["e"] = other["n"], other["e"]
	}
	data, err := json.Marshal(set)
	require.NoError(t, err)
	return data
}

// kubeAPI calls a Kubernetes API server with the credentials of a kubeconfig,
// such as the one kind writes.
type kubeAPI struct {
	server string
	ca     []byte // PEM
	client *http.Client
}

func newKubeAPI(t *testing.T) *kubeAPI {
	t.Helper()
	path := os.Getenv(kubeconfigPathVariable)
	if path == "" {
		t.Skipf("%s is not set", kubeconfigPathVariable)
	}
	// CI sets it to ~/.kube/config.
	if rest, ok := strings.CutPrefix(path, "~/"); ok {
		home, err := os.UserHomeDir()
		require.NoError(t, err)
		path = filepath.Join(home, rest)
	}
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var config struct {
		CurrentContext string `json:"current-context"`
		Contexts       []struct {
			Name    string `json:"name"`
			Context struct {
				Cluster string `json:"cluster"`
				User    string `json:"user"`
			} `json:"context"`
		} `json:"contexts"`
		Clusters []struct {
			Name    string `json:"name"`
			Cluster struct {
				Server string `json:"server"`
				CAData string `json:"certificate-authority-data"`
			} `json:"cluster"`
		} `json:"clusters"`
		Users []struct {
			Name string `json:"name"`
			User struct {
				CertData string `json:"client-certificate-data"`
				KeyData  string `json:"client-key-data"`
			} `json:"user"`
		} `json:"users"`
	}
	require.NoError(t, yaml.Unmarshal(data, &config))
	// The cluster of the current context, as kubectl would use: never
	// whichever comes first.
	require.NotEmpty(t, config.CurrentContext, "kubeconfig without current-context")
	ctxIndex := slices.IndexFunc(config.Contexts, func(c struct {
		Name    string `json:"name"`
		Context struct {
			Cluster string `json:"cluster"`
			User    string `json:"user"`
		} `json:"context"`
	},
	) bool {
		return c.Name == config.CurrentContext
	})
	require.NotEqual(t, -1, ctxIndex, "current-context %q not in the kubeconfig", config.CurrentContext)
	current := config.Contexts[ctxIndex].Context
	var server, caData, certData, keyData string
	for _, c := range config.Clusters {
		if c.Name == current.Cluster {
			server, caData = c.Cluster.Server, c.Cluster.CAData
		}
	}
	for _, u := range config.Users {
		if u.Name == current.User {
			certData, keyData = u.User.CertData, u.User.KeyData
		}
	}
	require.NotEmpty(t, server, "cluster %q of the current context not in the kubeconfig", current.Cluster)
	decode := func(s string) []byte {
		b, err := base64.StdEncoding.DecodeString(s)
		require.NoError(t, err)
		return b
	}
	ca := decode(caData)
	cert, err := tls.X509KeyPair(decode(certData), decode(keyData))
	require.NoError(t, err, "user %q of the current context has no client certificate", current.User)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(ca))
	return &kubeAPI{
		server: strings.TrimSuffix(server, "/"),
		ca:     ca,
		client: &http.Client{
			Timeout:   30 * time.Second,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}},
		},
	}
}

func (k *kubeAPI) do(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(data)
	}
	// Not t.Context(): it is canceled before cleanups delete what tests created.
	req, err := http.NewRequestWithContext(context.Background(), method, k.server+path, reader)
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	// kube-apiserver serves its keys only as application/jwk-set+json.
	req.Header.Set("Accept", "application/jwk-set+json, application/json")
	resp, err := k.client.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, data
}

// deleteLater deletes the object at path when the test ends, and fails the
// test if it could not.
func (k *kubeAPI) deleteLater(t *testing.T, path string) {
	t.Helper()
	t.Cleanup(func() {
		status, data := k.do(t, http.MethodDelete, path, nil)
		if status != http.StatusOK && status != http.StatusAccepted && status != http.StatusNotFound {
			t.Errorf("delete %s: %d %s", path, status, data)
		}
	})
}

// disposable reports whether the API server listens on a loopback address,
// as kind's does: the cluster is then taken to be a disposable test cluster.
func (k *kubeAPI) disposable() bool {
	u, err := url.Parse(k.server)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
}

func (k *kubeAPI) get(t *testing.T, path string) []byte {
	t.Helper()
	status, data := k.do(t, http.MethodGet, path, nil)
	require.Equal(t, http.StatusOK, status, "GET %s: %s", path, data)
	return data
}

func (k *kubeAPI) issuer(t *testing.T) string {
	t.Helper()
	var doc struct {
		Issuer string `json:"issuer"`
	}
	require.NoError(t, json.Unmarshal(k.get(t, "/.well-known/openid-configuration"), &doc))
	require.NotEmpty(t, doc.Issuer)
	return doc.Issuer
}

func (k *kubeAPI) caFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, k.ca, 0o600))
	return path
}

// createServiceAccount creates a service account in the default namespace,
// deleted when the test ends, and returns its UID.
func (k *kubeAPI) createServiceAccount(t *testing.T, name string) string {
	t.Helper()
	path := "/api/v1/namespaces/default/serviceaccounts"
	var status int
	var data []byte
	// A service account just deleted may linger for a moment.
	for range 20 {
		status, data = k.do(t, http.MethodPost, path, map[string]any{
			"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": name},
		})
		if status != http.StatusConflict {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	require.Equal(t, http.StatusCreated, status, "create service account: %s", data)
	k.deleteLater(t, path+"/"+name)
	var sa struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(data, &sa))
	return sa.Metadata.UID
}

func (k *kubeAPI) deleteServiceAccount(t *testing.T, name string) {
	t.Helper()
	status, data := k.do(t, http.MethodDelete, "/api/v1/namespaces/default/serviceaccounts/"+name, nil)
	require.Equal(t, http.StatusOK, status, "delete service account: %s", data)
}

// token returns a token of the service account for audience, valid for
// seconds, as the kubelet would project it.
func (k *kubeAPI) token(t *testing.T, name, audience string, seconds int) string {
	t.Helper()
	status, data := k.do(t, http.MethodPost, "/api/v1/namespaces/default/serviceaccounts/"+name+"/token", map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"spec":       map[string]any{"audiences": []string{audience}, "expirationSeconds": seconds},
	})
	require.Equal(t, http.StatusCreated, status, "token request: %s", data)
	var tr struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	require.NoError(t, json.Unmarshal(data, &tr))
	return tr.Status.Token
}

// createPod creates a Pod of the service account that is never scheduled, so
// that tokens can be bound to it as the kubelet binds them, and returns its
// name and UID. It is deleted when the test ends.
func (k *kubeAPI) createPod(t *testing.T, serviceAccount string) (string, string) {
	t.Helper()
	name := serviceAccount + "-pod"
	path := "/api/v1/namespaces/default/pods"
	status, data := k.do(t, http.MethodPost, path, map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": name},
		"spec": map[string]any{
			"serviceAccountName": serviceAccount,
			// No node has this label: the Pod stays pending.
			"nodeSelector": map[string]string{"dex.example.com/never": "true"},
			"containers":   []map[string]any{{"name": "pause", "image": "registry.k8s.io/pause:3.10"}},
		},
	})
	require.Equal(t, http.StatusCreated, status, "create pod: %s", data)
	k.deleteLater(t, path+"/"+name)
	var pod struct {
		Metadata struct {
			UID string `json:"uid"`
		} `json:"metadata"`
	}
	require.NoError(t, json.Unmarshal(data, &pod))
	return name, pod.Metadata.UID
}

// boundToken returns a token of the service account for audience, valid for
// seconds and bound to the Pod, as the kubelet requests it.
func (k *kubeAPI) boundToken(t *testing.T, name, audience string, seconds int, pod, podUID string) string {
	t.Helper()
	status, data := k.do(t, http.MethodPost, "/api/v1/namespaces/default/serviceaccounts/"+name+"/token", map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"spec": map[string]any{
			"audiences":         []string{audience},
			"expirationSeconds": seconds,
			"boundObjectRef":    map[string]any{"apiVersion": "v1", "kind": "Pod", "name": pod, "uid": podUID},
		},
	})
	require.Equal(t, http.StatusCreated, status, "token request: %s", data)
	var tr struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	require.NoError(t, json.Unmarshal(data, &tr))
	return tr.Status.Token
}

// allowAnonymousIssuerDiscovery lets unauthenticated clients read the
// cluster's discovery document and keys, as dex does, until the test ends.
func (k *kubeAPI) allowAnonymousIssuerDiscovery(t *testing.T) {
	t.Helper()
	name := "dex-federation-discovery-" + strings.ToLower(rand.Text()[:8])
	path := "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"
	status, data := k.do(t, http.MethodPost, path, map[string]any{
		"apiVersion": "rbac.authorization.k8s.io/v1",
		"kind":       "ClusterRoleBinding",
		"metadata":   map[string]any{"name": name},
		"roleRef":    map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "system:service-account-issuer-discovery"},
		"subjects":   []map[string]any{{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": "system:unauthenticated"}},
	})
	require.Equal(t, http.StatusCreated, status, "create cluster role binding: %s", data)
	k.deleteLater(t, path+"/"+name)

	// Wait for the authorizer to see the binding.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(k.ca)
	anonymous := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	require.Eventually(t, func() bool {
		resp, err := anonymous.Get(k.server + "/openid/v1/jwks")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}, 30*time.Second, 200*time.Millisecond, "anonymous access to the cluster's keys")
}

// rsaJWK returns the public members of a new RSA key.
func rsaJWK(t *testing.T) map[string]any {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return map[string]any{
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString([]byte{1, 0, 1}),
	}
}

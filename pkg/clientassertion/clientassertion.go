package clientassertion

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// TypeJWTBearer is the client_assertion_type of a JWT client assertion.
const TypeJWTBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

// maxAssertionFileSize bounds the assertion file: a projected token is about
// a kilobyte.
const maxAssertionFileSize = 64 << 10

// ReadFile reads the assertion at path. Surrounding whitespace is removed, so
// a file written with a trailing newline works. An empty file is an error.
// The file must be a regular file, symbolic links followed, of at most
// 64 KiB: the path is checked before it is opened, because opening a FIFO
// would block.
func ReadFile(path string) (string, error) {
	b, err := readRegularFile(path)
	if err != nil {
		return "", fmt.Errorf("read client assertion: %w", err)
	}
	assertion := strings.TrimSpace(string(b))
	if assertion == "" {
		return "", fmt.Errorf("read client assertion: %s is empty", path)
	}
	return assertion, nil
}

func readRegularFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxAssertionFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxAssertionFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxAssertionFileSize)
	}
	return b, nil
}

// RequireSecureURL returns an error unless rawURL is an absolute https URL,
// or http to a loopback host, without fragment: an assertion is a bearer
// credential, and so is anything that decides where it is sent.
func RequireSecureURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("parse %q: %w", rawURL, err)
	}
	if u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("%q is not absolute", rawURL)
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return fmt.Errorf("%q has a fragment", rawURL)
	}
	switch {
	case strings.EqualFold(u.Scheme, "https"):
		return nil
	case strings.EqualFold(u.Scheme, "http") && isLoopback(u.Hostname()):
		return nil
	default:
		return fmt.Errorf("%q must use https", rawURL)
	}
}

// NewHTTPClient returns a client for requests to the token endpoint tokenURL.
// It sends the requests through base's transport and adds the assertion read
// from path to every form POST to tokenURL, removing any client_secret. Other
// requests pass through unchanged.
//
// The file is not read for every request. When it holds a JWT, it is read
// again once the token has lived 80% of its lifetime, when the kubelet replaces
// a projected service account token, once it has expired, and at least every
// 10 minutes; otherwise every minute. It is also read again after the token
// endpoint refuses the client (401, or 400 invalid_client). Attempts to read it
// are at least 10 seconds apart. An expired token is not sent. Keep the
// returned client: the cache lives in it.
//
// The same assertion is sent with many requests, so the provider must accept
// an assertion more than once: one that enforces single use of each jti cannot
// be used. A projected service account token is meant to be reused.
//
// The assertion is a bearer credential, so tokenURL must use https; plain http
// is only accepted for a loopback host, for local development. The returned
// client does not follow redirects: a 307 or 308 would send the form body, and
// with it the assertion, to wherever the response points. The assertion is
// removed from the token endpoint's responses, so that an error that echoes the
// request cannot carry it into logs.
//
// Give the client to golang.org/x/oauth2 through the oauth2.HTTPClient context
// value, with the endpoint's AuthStyle set to oauth2.AuthStyleInParams so that
// no Authorization header is sent. Use it for token requests only: other calls
// may legitimately need to follow redirects.
func NewHTTPClient(base *http.Client, tokenURL, path string) (*http.Client, error) {
	if path == "" {
		return nil, errors.New("client assertion: no file path")
	}
	if err := RequireSecureURL(tokenURL); err != nil {
		return nil, fmt.Errorf("client assertion: token URL: %w", err)
	}
	u, _ := url.Parse(tokenURL)

	var (
		rt      http.RoundTripper = http.DefaultTransport
		timeout time.Duration
	)
	if base != nil {
		if base.Transport != nil {
			rt = base.Transport
		}
		timeout = base.Timeout
	}
	// The assertion must only reach the provider: a transport that does not
	// verify certificates would hand it to anyone on the path.
	if t, ok := rt.(*http.Transport); ok && t.TLSClientConfig != nil && t.TLSClientConfig.InsecureSkipVerify {
		return nil, errors.New("client assertion: the HTTP client does not verify certificates")
	}
	return &http.Client{
		Transport: &transport{base: rt, tokenURL: u, source: newSource(path)},
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

type transport struct {
	base     http.RoundTripper
	tokenURL *url.URL
	source   *source
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.isTokenRequest(req) {
		return t.base.RoundTrip(req)
	}

	// A RoundTripper must close the request body, even on error.
	var body []byte
	if req.Body != nil {
		var err error
		body, err = io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("client assertion: read token request: %w", err)
		}
	}

	assertion, generation, err := t.source.Assertion()
	if err != nil {
		return nil, fmt.Errorf("client assertion: %w", err)
	}

	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, fmt.Errorf("client assertion: parse token request: %w", err)
	}
	form.Del("client_secret")
	form.Set("client_assertion_type", TypeJWTBearer)
	form.Set("client_assertion", assertion)
	encoded := []byte(form.Encode())

	// A RoundTripper must not modify the request it was given.
	out := req.Clone(req.Context())
	out.Header.Del("Authorization")
	out.Body = io.NopCloser(bytes.NewReader(encoded))
	out.GetBody = func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(encoded)), nil
	}
	out.ContentLength = int64(len(encoded))
	out.Header.Set("Content-Length", strconv.Itoa(len(encoded)))
	resp, err := t.base.RoundTrip(out)
	if err != nil {
		return nil, err
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize))
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("client assertion: read token response: %w", err)
	}
	code := errorCode(resp.Header.Get("Content-Type"), respBody)
	// The provider refused the assertion: it may have been replaced early,
	// for example after the service account was recreated, so read the file
	// again. The file is never read more often than minRereadInterval.
	if resp.StatusCode == http.StatusUnauthorized || code == "invalid_client" {
		t.source.invalidate(generation)
	}
	// x/oauth2 also returns a RetrieveError for a 2xx response carrying
	// an OAuth error, including its decoded description and URI.
	if resp.StatusCode < 200 || resp.StatusCode > 299 || code != "" {
		return safeError(resp, code), nil
	}
	return redact(resp, respBody, assertion), nil
}

// errorCode returns the OAuth error code of a token endpoint error response,
// JSON or form-encoded as golang.org/x/oauth2 accepts, or "" when there is
// none. Never copy a provider-defined value into the logged error.
func errorCode(contentType string, body []byte) string {
	var code string
	mediaType, _, _ := mime.ParseMediaType(contentType)
	switch mediaType {
	case "application/x-www-form-urlencoded", "text/plain":
		if values, err := url.ParseQuery(string(body)); err == nil {
			code = values.Get("error")
		}
	default:
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &e) == nil {
			code = e.Error
		}
	}
	switch code {
	case "", "invalid_request", "invalid_client", "invalid_grant", "unauthorized_client",
		"unsupported_grant_type", "invalid_scope", "server_error", "temporarily_unavailable":
		return code
	default:
		// Even a short, plain-looking code can contain a credential.
		return "server_error"
	}
}

// safeError replaces an error response with one that holds only its status
// and OAuth error code. golang.org/x/oauth2 puts the body of an error
// response, decoded, in the error it returns, and dex logs that error: a
// server or proxy that echoes the request, even escaped, would otherwise
// write the assertion, or a refresh token, to the logs. The status text the
// peer chose is dropped too.
func safeError(resp *http.Response, code string) *http.Response {
	body := []byte("{}")
	if code != "" {
		body, _ = json.Marshal(map[string]string{"error": code})
	}
	resp.Status = fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
	resp.Header = http.Header{"Content-Type": {"application/json"}}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return resp
}

// maxResponseSize bounds how much of a token response is read. golang.org/x/oauth2
// reads no more than this either.
const maxResponseSize = 1 << 20

// redacted replaces the assertion in token endpoint responses.
const redacted = "[client_assertion]"

// redact gives a successful response the body body without assertion, in
// case a provider echoes it.
func redact(resp *http.Response, body []byte, assertion string) *http.Response {
	body = bytes.ReplaceAll(body, []byte(assertion), []byte(redacted))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return resp
}

// isTokenRequest reports whether req is a form POST to the token endpoint. The
// scheme and host are compared case-insensitively; the escaped path and the
// query exactly, so that a differently encoded path or another query, which
// may route elsewhere, does not match.
func (t *transport) isTokenRequest(req *http.Request) bool {
	if req.Method != http.MethodPost || req.URL == nil {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return false
	}
	return strings.EqualFold(req.URL.Scheme, t.tokenURL.Scheme) &&
		strings.EqualFold(req.URL.Host, t.tokenURL.Host) &&
		req.URL.EscapedPath() == t.tokenURL.EscapedPath() &&
		req.URL.RawQuery == t.tokenURL.RawQuery
}

// isLoopback reports whether host names the local machine.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

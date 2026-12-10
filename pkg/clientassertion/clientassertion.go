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

// ReadFile reads the assertion at path. Surrounding whitespace is removed, so
// a file written with a trailing newline works. An empty file is an error.
func ReadFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read client assertion: %w", err)
	}
	assertion := strings.TrimSpace(string(b))
	if assertion == "" {
		return "", fmt.Errorf("read client assertion: %s is empty", path)
	}
	return assertion, nil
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
	u, err := url.Parse(tokenURL)
	if err != nil {
		return nil, fmt.Errorf("client assertion: parse token URL: %w", err)
	}
	if u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("client assertion: token URL %q is not absolute", tokenURL)
	}
	if u.Fragment != "" || u.RawFragment != "" {
		return nil, fmt.Errorf("client assertion: token URL %q has a fragment", tokenURL)
	}
	switch {
	case strings.EqualFold(u.Scheme, "https"):
	case strings.EqualFold(u.Scheme, "http") && isLoopback(u.Hostname()):
	default:
		return nil, fmt.Errorf("client assertion: token URL %q must use https", tokenURL)
	}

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
	// The provider refused the assertion: it may have been replaced early,
	// for example after the service account was recreated, so read the file
	// again. The file is never read more often than minRereadInterval.
	if refusesClient(resp.StatusCode, respBody) {
		t.source.invalidate(generation)
	}
	return redact(resp, respBody, assertion), nil
}

// refusesClient reports whether a token endpoint response refuses the client's
// authentication: a 401, or a 400 with the invalid_client error (RFC 6749
// §5.2). Other errors, such as invalid_grant for an expired code, say nothing
// about the assertion.
func refusesClient(status int, body []byte) bool {
	switch status {
	case http.StatusUnauthorized:
		return true
	case http.StatusBadRequest:
		var e struct {
			Error string `json:"error"`
		}
		return json.Unmarshal(body, &e) == nil && e.Error == "invalid_client"
	default:
		return false
	}
}

// maxResponseSize bounds how much of a token response is read. golang.org/x/oauth2
// reads no more than this either.
const maxResponseSize = 1 << 20

// redacted replaces the assertion in token endpoint responses.
const redacted = "[client_assertion]"

// redact gives resp the body body without assertion. golang.org/x/oauth2 puts
// the body of an error response, or its error_description, in the error it
// returns, and dex logs that error: a server or proxy that echoes the request
// would otherwise write the assertion to the logs.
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

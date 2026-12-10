package clientassertion

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"mime"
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
// The returned client does not follow redirects: a 307 or 308 would send the
// form body, and with it the assertion, to wherever the response points.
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
		Transport: &transport{base: rt, tokenURL: u, path: path},
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

type transport struct {
	base     http.RoundTripper
	tokenURL *url.URL
	path     string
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

	assertion, err := ReadFile(t.path)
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
	return t.base.RoundTrip(out)
}

// isTokenRequest reports whether req is a form POST to the token endpoint. The
// scheme and host are compared case-insensitively, the path exactly.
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
		req.URL.Path == t.tokenURL.Path
}

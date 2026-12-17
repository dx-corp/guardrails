package auth

import (
	"net"
	"net/http"
	"strings"
	"time"
)

// NewHTTPClient returns a client that applies one bearer credential without
// mutating caller-owned requests or headers.
func NewHTTPClient(token string) *http.Client {
	return NewHTTPClientWithTimeout(token, 45*time.Second)
}

func NewHTTPClientWithTimeout(token string, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 45 * time.Second
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		base = &http.Transport{}
	}
	transport := base.Clone()
	transport.DialContext = (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	transport.TLSHandshakeTimeout = 5 * time.Second
	transport.ResponseHeaderTimeout = timeout
	transport.ExpectContinueTimeout = time.Second
	transport.IdleConnTimeout = 90 * time.Second
	return &http.Client{Timeout: timeout, CheckRedirect: noRedirect, Transport: bearerTransport{token: strings.TrimSpace(token), base: transport}}
}

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (t bearerTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	if t.token != "" {
		clone.Header.Set("Authorization", "Bearer "+t.token)
	}
	return t.base.RoundTrip(clone)
}

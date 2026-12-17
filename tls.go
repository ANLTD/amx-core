package amx

import (
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// TLSConfig returns a copy of base (nil for an empty one) with the
// connection rules of the spec (Security): TLS 1.3 only and the X25519MLKEM768 key
// exchange only, with no fallback. Use it on both sides: in the HTTP
// server that serves the AMX API and in the client that calls other
// servers. A peer without X25519MLKEM768 cannot connect.
func TLSConfig(base *tls.Config) *tls.Config {
	var c *tls.Config
	if base != nil {
		c = base.Clone()
	} else {
		c = &tls.Config{}
	}
	c.MinVersion = tls.VersionTLS13
	c.MaxVersion = tls.VersionTLS13
	c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	return c
}

// NewHTTPClient returns an HTTP client for calls to other AMX servers:
// TLSConfig(base) and sensible timeouts. Redirects are not followed, as
// the server API has none.
func NewHTTPClient(base *tls.Config) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	return &http.Client{
		Timeout: 2 * time.Minute,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSClientConfig:       TLSConfig(base),
			ForceAttemptHTTP2:     true,
			MaxIdleConnsPerHost:   4,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 30 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

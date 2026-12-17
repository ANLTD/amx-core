package amx

import "crypto/tls"

// TLSConfig returns a copy of base (nil for an empty one) with the
// connection rules of [Security]: TLS 1.3 only and the X25519MLKEM768 key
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

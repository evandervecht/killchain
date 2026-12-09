package server

import "crypto/tls"

// An explicit list replaces Go's default and drops the hybrid post-quantum group.
func tlsConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
}

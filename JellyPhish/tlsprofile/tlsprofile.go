// Package tlsprofile builds the TLS configuration for the phishing server's
// HTTPS listener, shaped to resemble a chosen server profile.
//
// A JA3S fingerprint summarizes the ServerHello — the negotiated TLS version and
// the cipher the server selects. Serving Go's default profile is itself a tell;
// letting an operator pick a profile that matches the infrastructure they are
// emulating (a modern stack, a middle-of-the-road one, or an older IIS/Apache)
// helps the edge blend in. Note that Go's standard library does not expose full
// ClientHello/ServerHello control, so this is an approximation, not byte-exact
// JA3S emulation.
package tlsprofile

import "crypto/tls"

// intermediateCiphers is a broad TLS 1.2 suite list resembling a typical
// "intermediate" web-server configuration.
var intermediateCiphers = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
}

// legacyCiphers resembles an older server that still negotiates CBC suites.
// These are weaker and are offered only to emulate legacy infrastructure.
var legacyCiphers = []uint16{
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
}

// defaultConfig is the built-in profile (modern, TLS 1.2+).
func defaultConfig() *tls.Config {
	return &tls.Config{
		PreferServerCipherSuites: true,
		CurvePreferences:         []tls.CurveID{tls.X25519, tls.CurveP256},
		MinVersion:               tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

// Build returns the TLS configuration for the named profile. Recognized names
// are "modern" (TLS 1.3 only), "intermediate" (TLS 1.2, broad suites), and
// "legacy" (TLS 1.0+, includes CBC suites). Any other value — including "" —
// yields the built-in default profile.
func Build(profile string) *tls.Config {
	switch profile {
	case "modern":
		return &tls.Config{MinVersion: tls.VersionTLS13}
	case "intermediate":
		return &tls.Config{
			PreferServerCipherSuites: true,
			MinVersion:               tls.VersionTLS12,
			CipherSuites:             intermediateCiphers,
		}
	case "legacy":
		return &tls.Config{
			PreferServerCipherSuites: true,
			MinVersion:               tls.VersionTLS10,
			CipherSuites:             legacyCiphers,
		}
	default:
		return defaultConfig()
	}
}

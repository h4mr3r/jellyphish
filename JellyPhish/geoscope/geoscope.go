// Package geoscope restricts live phishing behavior to inbound requests that
// resolve to an allowlisted country. It is the geographic counterpart to the
// CIDR-based netscope: an authorized engagement usually knows which countries
// the target population is in, so requests from elsewhere (foreign scanners,
// sandboxes) can be served a benign response and recorded as nothing.
//
// Country resolution uses the MaxMind database GoPhish already ships for result
// geolocation (static/db/geolite2-city.mmdb). ASN allowlisting fits the same
// shape and can be added with an ASN database.
package geoscope

import (
	"fmt"
	"net"
	"strings"

	maxminddb "github.com/oschwald/maxminddb-golang"
)

// geoRecord is the subset of a MaxMind record we need.
type geoRecord struct {
	Country struct {
		ISOCode string `maxminddb:"iso_code"`
	} `maxminddb:"country"`
}

// Reader resolves an IP to a MaxMind record. *maxminddb.Reader satisfies it;
// tests provide a stub.
type Reader interface {
	Lookup(ip net.IP, result interface{}) error
}

// Scope holds the configured country allowlist and resolver.
type Scope struct {
	enabled bool
	allowed map[string]bool
	reader  Reader
}

// Default is the process-wide scope. Its zero value allows everything.
var Default = &Scope{}

// New builds a scope from ISO country codes and a resolver.
func New(enabled bool, countries []string, reader Reader) *Scope {
	allowed := make(map[string]bool, len(countries))
	for _, c := range countries {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c != "" {
			allowed[c] = true
		}
	}
	return &Scope{enabled: enabled, allowed: allowed, reader: reader}
}

// Configure opens the MaxMind database at dbPath and sets the process-wide
// scope. It is a no-op (allow everything) when disabled or when no countries are
// listed. When enabled with countries it returns an error if the database can't
// be opened, so the caller can fail closed at startup.
func Configure(enabled bool, countries []string, dbPath string) error {
	if !enabled || len(countries) == 0 {
		Default = New(false, countries, nil)
		return nil
	}
	reader, err := maxminddb.Open(dbPath)
	if err != nil {
		return fmt.Errorf("geoscope: cannot open GeoIP database %q: %v", dbPath, err)
	}
	Default = New(true, countries, reader)
	return nil
}

// Enforcing reports whether the scope is actively restricting traffic.
func (s *Scope) Enforcing() bool {
	return s != nil && s.enabled && len(s.allowed) > 0 && s.reader != nil
}

// Allowed reports whether the client IP resolves to an allowlisted country. It
// fails closed: an unparseable address, a lookup error, or a country not on the
// list is rejected.
func (s *Scope) Allowed(ipStr string) bool {
	if !s.Enforcing() {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	var rec geoRecord
	if err := s.reader.Lookup(ip, &rec); err != nil {
		return false
	}
	return s.allowed[strings.ToUpper(rec.Country.ISOCode)]
}

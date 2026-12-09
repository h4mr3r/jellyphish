// Package netscope restricts which inbound client IP addresses see live
// phishing behavior. During an authorized engagement the operator knows the
// network ranges the target population browses from; requests from anywhere else
// (scanners, sandboxes, curious third parties) can be served a benign response
// and recorded as nothing. This keeps the simulation scoped to the authorized
// audience and reduces exposure of the content.
//
// It is CIDR-based and dependency-free. Country/ASN allowlisting via a GeoIP
// database is a natural extension but requires shipping and updating that data;
// operators can express ASN ownership as CIDR ranges here today.
package netscope

import (
	"fmt"
	"net"
	"strings"
)

// Scope holds the configured inbound allowlist.
type Scope struct {
	enabled bool
	nets    []*net.IPNet
}

// Default is the process-wide scope. Its zero value allows everything.
var Default = &Scope{}

// Configure sets the process-wide scope. A malformed CIDR returns an error so
// the caller can fail closed at startup rather than silently ignore an intended
// restriction. Call once before serving.
func Configure(enabled bool, cidrs []string) error {
	nets, err := parseCIDRs(cidrs)
	if err != nil {
		return err
	}
	Default = &Scope{enabled: enabled, nets: nets}
	return nil
}

// Enforcing reports whether the scope is actively restricting traffic.
func (s *Scope) Enforcing() bool {
	return s != nil && s.enabled && len(s.nets) > 0
}

// Allowed reports whether a request from ipStr may see live phishing behavior.
// When the scope is disabled or has no ranges it allows everything; when it is
// enforcing it fails closed, so an unparseable address is rejected.
func (s *Scope) Allowed(ipStr string) bool {
	if !s.Enforcing() {
		return true
	}
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	for _, n := range s.nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// parseCIDRs accepts CIDR ranges as well as bare IPs (treated as a single host).
func parseCIDRs(cidrs []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(cidrs))
	for _, entry := range cidrs {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			if ip.To4() != nil {
				entry += "/32"
			} else {
				entry += "/128"
			}
		}
		_, parsed, err := net.ParseCIDR(entry)
		if err != nil {
			return nil, fmt.Errorf("netscope: invalid CIDR %q: %v", entry, err)
		}
		nets = append(nets, parsed)
	}
	return nets, nil
}

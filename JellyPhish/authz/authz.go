// Package authz implements the engagement authorization gate and kill switch
// that constrain who a JellyPhish deployment may send simulated phishing to, and
// give an operator a single "stop everything" control.
//
// A deployment runs one exercise for one team, so the gate is a process-wide
// singleton (Default). When enforcement is enabled, mail is only generated for
// recipients whose domain is in scope and only within the authorized time
// window. The kill switch immediately blocks all sending regardless of policy
// and is used to neutralize live landing pages. All checks fail closed.
package authz

import (
	"fmt"
	"strings"
	"sync"
	"time"
)

// Guard holds the active engagement authorization state. The zero value is a
// usable, non-enforcing guard: nothing is restricted until Configure enables
// enforcement, but the kill switch still works.
type Guard struct {
	mu             sync.RWMutex
	enforce        bool
	allowedDomains []string
	start          time.Time
	end            time.Time
	killed         bool
}

// Default is the process-wide guard consulted by the send path and the phishing
// server.
var Default = &Guard{}

// Configure sets the enforcement policy. Domains are matched case-insensitively
// against the recipient's domain; an empty list means no domain restriction.
// Zero start/end times leave that side of the window unbounded. Configure does
// not change the kill switch.
func (g *Guard) Configure(enforce bool, allowedDomains []string, start, end time.Time) {
	normalized := make([]string, 0, len(allowedDomains))
	for _, d := range allowedDomains {
		d = strings.TrimSpace(strings.ToLower(d))
		if d != "" {
			normalized = append(normalized, d)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.enforce = enforce
	g.allowedDomains = normalized
	g.start = start
	g.end = end
}

// Kill engages the kill switch, blocking all sending unconditionally. It is
// idempotent.
func (g *Guard) Kill() {
	g.mu.Lock()
	g.killed = true
	g.mu.Unlock()
}

// Revive clears the kill switch. The enforcement policy is left unchanged.
func (g *Guard) Revive() {
	g.mu.Lock()
	g.killed = false
	g.mu.Unlock()
}

// ExpireIfEnded engages the kill switch when the configured engagement end time
// is set and has passed, and the switch is not already engaged. It reports
// whether it engaged the switch on this call (true exactly once, on the
// transition), so the caller can log and audit the expiry a single time. A zero
// end time (unbounded) never expires.
func (g *Guard) ExpireIfEnded(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.end.IsZero() || now.Before(g.end) || g.killed {
		return false
	}
	g.killed = true
	return true
}

// Killed reports whether the kill switch is currently engaged.
func (g *Guard) Killed() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.killed
}

// Enforcing reports whether the authorization gate is actively enforced.
func (g *Guard) Enforcing() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.enforce
}

// AllowedDomains returns a copy of the configured recipient-domain allowlist.
func (g *Guard) AllowedDomains() []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]string, len(g.allowedDomains))
	copy(out, g.allowedDomains)
	return out
}

// Window returns the configured start and end of the engagement window. Zero
// times mean that side is unbounded.
func (g *Guard) Window() (start, end time.Time) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.start, g.end
}

// CheckRecipient returns nil if a message may be sent to the given recipient
// under the current policy, or an error explaining why it is blocked. It fails
// closed: the kill switch blocks unconditionally, and when enforcement is on an
// address whose domain cannot be determined is rejected.
func (g *Guard) CheckRecipient(recipient string) error {
	g.mu.RLock()
	defer g.mu.RUnlock()

	if g.killed {
		return fmt.Errorf("authz: kill switch engaged; sending is halted")
	}
	if !g.enforce {
		return nil
	}
	now := time.Now()
	if !g.start.IsZero() && now.Before(g.start) {
		return fmt.Errorf("authz: engagement has not started (starts %s)", g.start.Format(time.RFC3339))
	}
	if !g.end.IsZero() && now.After(g.end) {
		return fmt.Errorf("authz: engagement window has ended (ended %s)", g.end.Format(time.RFC3339))
	}
	if len(g.allowedDomains) > 0 {
		domain, err := domainOf(recipient)
		if err != nil {
			return fmt.Errorf("authz: %v", err)
		}
		for _, d := range g.allowedDomains {
			if domain == d {
				return nil
			}
		}
		return fmt.Errorf("authz: recipient domain %q is not in the authorized scope", domain)
	}
	return nil
}

// domainOf extracts the lowercased domain from an email address, tolerating a
// "Name <local@domain>" form as well as a bare address.
func domainOf(email string) (string, error) {
	email = strings.TrimSpace(email)
	if i := strings.LastIndex(email, "<"); i >= 0 {
		email = strings.TrimSuffix(email[i+1:], ">")
	}
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return "", fmt.Errorf("cannot determine domain of recipient %q", email)
	}
	return strings.ToLower(strings.TrimSpace(email[at+1:])), nil
}

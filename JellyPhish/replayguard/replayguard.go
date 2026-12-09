// Package replayguard implements opt-in one-time-link protection. Mail security
// products and sandboxes commonly re-fetch a link (at delivery, then again when
// a user reports it), and a link that leaks can be replayed later. When enabled,
// once a single-stage landing page has been genuinely visited, later visits are
// treated as replays and served a benign response, so a re-scan or a shared URL
// does not re-expose the content or inflate metrics.
//
// It is deliberately not applied to multi-stage pages: those advance a recipient
// across stages that legitimately re-hit the landing endpoint, so "already
// visited" is not a replay there. Combine this with the User-Agent and network
// gates, which filter most automation before the first visit is recorded.
package replayguard

// Guard holds the opt-in replay-protection setting.
type Guard struct {
	enabled bool
}

// Default is the process-wide guard. Its zero value is disabled.
var Default = &Guard{}

// Configure sets the process-wide guard. Call once at startup.
func Configure(enabled bool) {
	Default = &Guard{enabled: enabled}
}

// Enabled reports whether replay protection is active.
func (g *Guard) Enabled() bool {
	return g != nil && g.enabled
}

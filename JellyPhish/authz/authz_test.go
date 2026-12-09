package authz

import (
	"testing"
	"time"
)

func TestDisabledGuardAllowsEverything(t *testing.T) {
	g := &Guard{}
	if err := g.CheckRecipient("anyone@anywhere.example"); err != nil {
		t.Fatalf("non-enforcing guard should allow all recipients, got: %v", err)
	}
}

func TestKillSwitchBlocksEvenWhenNotEnforcing(t *testing.T) {
	g := &Guard{}
	g.Kill()
	if !g.Killed() {
		t.Fatal("Killed() should report true after Kill()")
	}
	if err := g.CheckRecipient("target@in-scope.example"); err == nil {
		t.Fatal("kill switch must block sending unconditionally")
	}
	g.Revive()
	if g.Killed() {
		t.Fatal("Killed() should report false after Revive()")
	}
	if err := g.CheckRecipient("target@in-scope.example"); err != nil {
		t.Fatalf("after revive a non-enforcing guard should allow, got: %v", err)
	}
}

func TestDomainScopeEnforcement(t *testing.T) {
	g := &Guard{}
	g.Configure(true, []string{"In-Scope.Example", "  second.example  "}, time.Time{}, time.Time{})

	if err := g.CheckRecipient("victim@in-scope.example"); err != nil {
		t.Fatalf("in-scope recipient should be allowed, got: %v", err)
	}
	// Case-insensitive and whitespace-normalized allowlist entries.
	if err := g.CheckRecipient("victim@SECOND.example"); err != nil {
		t.Fatalf("case-insensitive match should be allowed, got: %v", err)
	}
	if err := g.CheckRecipient("victim@out-of-scope.example"); err == nil {
		t.Fatal("out-of-scope recipient must be blocked")
	}
	// "Name <addr>" form is tolerated.
	if err := g.CheckRecipient("Target User <victim@in-scope.example>"); err != nil {
		t.Fatalf("named-address form should be parsed and allowed, got: %v", err)
	}
	// Malformed address fails closed.
	if err := g.CheckRecipient("not-an-email"); err == nil {
		t.Fatal("malformed recipient must be rejected when enforcing")
	}
}

func TestEmptyAllowlistMeansNoDomainRestriction(t *testing.T) {
	g := &Guard{}
	g.Configure(true, nil, time.Time{}, time.Time{})
	if err := g.CheckRecipient("anyone@anywhere.example"); err != nil {
		t.Fatalf("empty allowlist should impose no domain restriction, got: %v", err)
	}
}

func TestTimeWindowEnforcement(t *testing.T) {
	now := time.Now()

	// Window entirely in the future.
	g := &Guard{}
	g.Configure(true, nil, now.Add(time.Hour), now.Add(2*time.Hour))
	if err := g.CheckRecipient("x@y.example"); err == nil {
		t.Fatal("sending before the window opens must be blocked")
	}

	// Window entirely in the past.
	g.Configure(true, nil, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if err := g.CheckRecipient("x@y.example"); err == nil {
		t.Fatal("sending after the window closes must be blocked")
	}

	// Currently open window.
	g.Configure(true, nil, now.Add(-time.Hour), now.Add(time.Hour))
	if err := g.CheckRecipient("x@y.example"); err != nil {
		t.Fatalf("sending inside the window should be allowed, got: %v", err)
	}
}

func TestExpireIfEnded(t *testing.T) {
	g := &Guard{}
	end := time.Date(2026, 7, 19, 17, 0, 0, 0, time.UTC)
	g.Configure(true, nil, time.Time{}, end)

	// Before the end: no expiry, switch stays clear.
	if g.ExpireIfEnded(end.Add(-time.Minute)) {
		t.Fatalf("should not expire before the end time")
	}
	if g.Killed() {
		t.Fatalf("kill switch should not be engaged before expiry")
	}

	// At/after the end: engages exactly once.
	if !g.ExpireIfEnded(end) {
		t.Fatalf("should expire at the end time")
	}
	if !g.Killed() {
		t.Fatalf("kill switch should be engaged after expiry")
	}
	if g.ExpireIfEnded(end.Add(time.Hour)) {
		t.Fatalf("expiry must fire only once (transition), not on every call")
	}
}

func TestExpireIfEndedUnbounded(t *testing.T) {
	g := &Guard{}
	g.Configure(true, nil, time.Time{}, time.Time{}) // no end
	if g.ExpireIfEnded(time.Now().Add(1000 * time.Hour)) {
		t.Fatalf("an unbounded window must never auto-expire")
	}
}

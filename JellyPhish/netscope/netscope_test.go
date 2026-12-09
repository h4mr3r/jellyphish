package netscope

import "testing"

func TestDisabledAllowsEverything(t *testing.T) {
	s := &Scope{}
	if s.Enforcing() {
		t.Fatal("zero-value scope should not enforce")
	}
	if !s.Allowed("8.8.8.8") {
		t.Fatal("disabled scope must allow any address")
	}
}

func TestEnabledButEmptyAllowsEverything(t *testing.T) {
	if err := Configure(true, nil); err != nil {
		t.Fatalf("Configure: %v", err)
	}
	defer func() { Default = &Scope{} }()
	if Default.Enforcing() {
		t.Fatal("enabled with no ranges should not enforce")
	}
	if !Default.Allowed("8.8.8.8") {
		t.Fatal("no ranges means no restriction")
	}
}

func TestCIDRMembership(t *testing.T) {
	s, err := scopeFor(t, true, []string{"10.0.0.0/8", "192.168.1.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"10.1.2.3", "192.168.1.42"}
	for _, ip := range allowed {
		if !s.Allowed(ip) {
			t.Fatalf("%s should be allowed", ip)
		}
	}
	blocked := []string{"8.8.8.8", "192.168.2.1", "172.16.0.1"}
	for _, ip := range blocked {
		if s.Allowed(ip) {
			t.Fatalf("%s should be blocked", ip)
		}
	}
}

func TestBareIPAndIPv6(t *testing.T) {
	s, err := scopeFor(t, true, []string{"203.0.113.7", "2001:db8::/32"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.Allowed("203.0.113.7") {
		t.Fatal("bare IP host should be allowed")
	}
	if s.Allowed("203.0.113.8") {
		t.Fatal("neighbor of a /32 host should be blocked")
	}
	if !s.Allowed("2001:db8::1") {
		t.Fatal("in-range IPv6 should be allowed")
	}
}

func TestUnparseableFailsClosed(t *testing.T) {
	s, err := scopeFor(t, true, []string{"10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Allowed("not-an-ip") {
		t.Fatal("unparseable address must be blocked while enforcing")
	}
}

func TestInvalidCIDRErrors(t *testing.T) {
	if _, err := parseCIDRs([]string{"10.0.0.0/999"}); err == nil {
		t.Fatal("invalid CIDR should return an error")
	}
}

func scopeFor(t *testing.T, enabled bool, cidrs []string) (*Scope, error) {
	t.Helper()
	nets, err := parseCIDRs(cidrs)
	if err != nil {
		return nil, err
	}
	return &Scope{enabled: enabled, nets: nets}, nil
}

package geoscope

import (
	"net"
	"testing"
)

// stubReader returns a fixed country for any IP.
type stubReader struct{ country string }

func (s stubReader) Lookup(ip net.IP, result interface{}) error {
	rec := result.(*geoRecord)
	rec.Country.ISOCode = s.country
	return nil
}

func TestDisabledAllowsEverything(t *testing.T) {
	s := &Scope{}
	if s.Enforcing() {
		t.Fatal("zero-value scope should not enforce")
	}
	if !s.Allowed("8.8.8.8") {
		t.Fatal("disabled scope must allow any address")
	}
}

func TestCountryMembershipWithStub(t *testing.T) {
	s := New(true, []string{"us", " GB "}, stubReader{country: "US"})
	if !s.Allowed("1.2.3.4") {
		t.Fatal("US should be allowed (case-insensitive list)")
	}
	blocked := New(true, []string{"JP"}, stubReader{country: "US"})
	if blocked.Allowed("1.2.3.4") {
		t.Fatal("US should be blocked when only JP is allowed")
	}
}

func TestNoCountryFailsClosed(t *testing.T) {
	s := New(true, []string{"US"}, stubReader{country: ""})
	if s.Allowed("10.0.0.1") {
		t.Fatal("an IP that resolves to no country must be blocked while enforcing")
	}
	if s.Allowed("not-an-ip") {
		t.Fatal("an unparseable address must be blocked while enforcing")
	}
}

// TestRealDatabase exercises the bundled MaxMind db so the resolver wiring is
// verified, not just the membership logic.
func TestRealDatabase(t *testing.T) {
	const db = "../static/db/geolite2-city.mmdb"
	if err := Configure(true, []string{"US"}, db); err != nil {
		t.Fatalf("Configure with real db: %v", err)
	}
	defer func() { Default = &Scope{} }()

	if !Default.Allowed("8.8.8.8") {
		t.Fatal("8.8.8.8 resolves to US and should be allowed")
	}
	if Default.Allowed("1.1.1.1") {
		t.Fatal("1.1.1.1 resolves to AU and should be blocked when only US is allowed")
	}
	if Default.Allowed("127.0.0.1") {
		t.Fatal("loopback has no country and should be blocked while enforcing")
	}
}

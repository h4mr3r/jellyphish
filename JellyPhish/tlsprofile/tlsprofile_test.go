package tlsprofile

import (
	"crypto/tls"
	"testing"
)

func TestDefaultProfile(t *testing.T) {
	for _, name := range []string{"", "unknown-profile"} {
		c := Build(name)
		if c.MinVersion != tls.VersionTLS12 {
			t.Fatalf("%q: default profile should be TLS 1.2 min, got %x", name, c.MinVersion)
		}
		if len(c.CipherSuites) == 0 {
			t.Fatalf("%q: default profile should set explicit cipher suites", name)
		}
	}
}

func TestModernProfileIsTLS13(t *testing.T) {
	c := Build("modern")
	if c.MinVersion != tls.VersionTLS13 {
		t.Fatalf("modern profile should require TLS 1.3, got %x", c.MinVersion)
	}
}

func TestIntermediateProfile(t *testing.T) {
	c := Build("intermediate")
	if c.MinVersion != tls.VersionTLS12 {
		t.Fatalf("intermediate should be TLS 1.2 min, got %x", c.MinVersion)
	}
}

func TestLegacyProfileAllowsOldVersionsAndCBC(t *testing.T) {
	c := Build("legacy")
	if c.MinVersion != tls.VersionTLS10 {
		t.Fatalf("legacy should allow down to TLS 1.0, got %x", c.MinVersion)
	}
	found := false
	for _, cs := range c.CipherSuites {
		if cs == tls.TLS_RSA_WITH_AES_128_CBC_SHA {
			found = true
		}
	}
	if !found {
		t.Fatal("legacy profile should include a CBC cipher suite to emulate older servers")
	}
}

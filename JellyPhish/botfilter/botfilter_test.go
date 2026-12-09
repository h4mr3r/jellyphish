package botfilter

import "testing"

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

func TestDisabledMatchesNothing(t *testing.T) {
	f := &Filter{}
	if f.Enabled() {
		t.Fatal("zero-value filter should be disabled")
	}
	if f.IsScanner("Googlebot/2.1") {
		t.Fatal("disabled filter must classify nothing as a scanner")
	}
}

func TestKnownScannersDetected(t *testing.T) {
	f := New(true, true, nil)
	scanners := []string{
		"Googlebot/2.1 (+http://www.google.com/bot.html)",
		"curl/7.88.1",
		"python-requests/2.31.0",
		"Go-http-client/1.1",
		"Mozilla/5.0 (compatible; BingPreview/1.0b)",
		"HeadlessChrome/120.0",
		"facebookexternalhit/1.1",
	}
	for _, ua := range scanners {
		if !f.IsScanner(ua) {
			t.Fatalf("expected %q to be classified as a scanner", ua)
		}
	}
}

func TestRealBrowserNotScanner(t *testing.T) {
	f := New(true, true, nil)
	browsers := []string{
		chromeUA,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
	}
	for _, ua := range browsers {
		if f.IsScanner(ua) {
			t.Fatalf("real browser %q must not be classified as a scanner", ua)
		}
	}
}

func TestEmptyUserAgent(t *testing.T) {
	if !New(true, true, nil).IsScanner("") {
		t.Fatal("empty UA should be a scanner when block_empty is on")
	}
	if New(true, false, nil).IsScanner("") {
		t.Fatal("empty UA should be allowed when block_empty is off")
	}
}

func TestCustomPattern(t *testing.T) {
	f := New(true, false, []string{"AcmeMailGuard"})
	if !f.IsScanner("AcmeMailGuard/3.2 (link checker)") {
		t.Fatal("custom pattern should match (case-insensitively)")
	}
	if f.IsScanner(chromeUA) {
		t.Fatal("custom pattern must not affect real browsers")
	}
}

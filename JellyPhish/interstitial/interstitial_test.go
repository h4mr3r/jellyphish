package interstitial

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
)

// reconstruct reverses the served challenge page back to the original HTML,
// proving the payload round-trips through the mask/base64/chunk scheme.
func reconstruct(t *testing.T, page string) string {
	t.Helper()
	m := regexp.MustCompile(`var p=\[(.*?)\],k=`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("could not find payload array in challenge page")
	}
	var joined strings.Builder
	for _, part := range strings.Split(m[1], ",") {
		joined.WriteString(strings.Trim(part, `"`))
	}
	mm := regexp.MustCompile(`,k=(\d+),`).FindStringSubmatch(page)
	if mm == nil {
		t.Fatalf("could not find mask in challenge page")
	}
	var mask int
	for _, c := range mm[1] {
		mask = mask*10 + int(c-'0')
	}
	decoded, err := base64.StdEncoding.DecodeString(joined.String())
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	out := make([]byte, len(decoded))
	for i := range decoded {
		out[i] = decoded[i] ^ byte(mask)
	}
	return string(out)
}

func TestWrapRoundTrips(t *testing.T) {
	for _, in := range []string{
		"",
		"<html><body><form action=\"/login\"><input name=\"password\"></form></body></html>",
		"unicode: café — 日本語 — €",
		strings.Repeat("<div>Office 365 sign in</div>", 100),
	} {
		page, err := Wrap(in)
		if err != nil {
			t.Fatalf("Wrap: %v", err)
		}
		if got := reconstruct(t, page); got != in {
			t.Errorf("round-trip mismatch:\n got: %q\nwant: %q", got, in)
		}
	}
}

func TestWrapHidesContentAndChallenges(t *testing.T) {
	secret := "Office365 password reset — enter your corporate credentials"
	src := "<html><body><h1>" + secret + "</h1><input type=\"password\" name=\"pw\"></body></html>"
	page, err := Wrap(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{secret, "name=\"pw\"", "type=\"password\"", "<h1>"} {
		if strings.Contains(page, needle) {
			t.Errorf("challenge page leaks %q", needle)
		}
	}
	// It must actually be a browser-check challenge, not a plain reveal.
	for _, want := range []string{"Checking your browser", "setTimeout", "TextDecoder", "navigator"} {
		if !strings.Contains(page, want) {
			t.Errorf("challenge page missing expected marker %q", want)
		}
	}
}

func TestWrapMaskVaries(t *testing.T) {
	const in = "<html><body>same</body></html>"
	seen := map[string]bool{}
	for i := 0; i < 40; i++ {
		page, _ := Wrap(in)
		seen[page] = true
	}
	if len(seen) < 2 {
		t.Errorf("expected random mask to vary output, got %d distinct", len(seen))
	}
}

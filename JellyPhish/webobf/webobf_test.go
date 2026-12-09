package webobf

import (
	"encoding/base64"
	"regexp"
	"strings"
	"testing"
)

// reconstruct mimics the browser bootstrap: pull the chunk array and mask out of
// the generated page, then reverse the transform, so the test proves the wire
// format actually round-trips to the original HTML.
func reconstruct(t *testing.T, page string) string {
	t.Helper()
	chunkRe := regexp.MustCompile(`var p=\[(.*?)\]\.join`)
	m := chunkRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("could not find chunk array in page")
	}
	var joined strings.Builder
	for _, part := range strings.Split(m[1], ",") {
		joined.WriteString(strings.Trim(part, `"`))
	}
	maskRe := regexp.MustCompile(`,k=(\d+),`)
	mm := maskRe.FindStringSubmatch(page)
	if mm == nil {
		t.Fatalf("could not find mask in page")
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

func TestObfuscateRoundTrips(t *testing.T) {
	cases := []string{
		"",
		"<html><body><form action=\"/login\"><input name=\"password\"></form></body></html>",
		"unicode: café — 日本語 — €",
		strings.Repeat("<div>phishing content Office 365 sign in</div>", 200),
	}
	for _, in := range cases {
		page, err := Obfuscate(in)
		if err != nil {
			t.Fatalf("Obfuscate(%q): %v", in[:min(len(in), 20)], err)
		}
		if got := reconstruct(t, page); got != in {
			t.Errorf("round-trip mismatch:\n got: %q\nwant: %q", got, in)
		}
	}
}

// TestObfuscateHidesContent is the whole point: sensitive strings from the
// source HTML must not appear verbatim in the served body.
func TestObfuscateHidesContent(t *testing.T) {
	secret := "Office365 password reset — enter your corporate credentials"
	src := "<html><body><h1>" + secret + "</h1><input name=\"password\" type=\"password\"></body></html>"
	page, err := Obfuscate(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{secret, "password", "type=\"password\"", "<h1>"} {
		if strings.Contains(page, needle) {
			t.Errorf("obfuscated page leaks %q", needle)
		}
	}
	if !strings.Contains(page, "TextDecoder") {
		t.Errorf("expected the JS bootstrap to be present")
	}
}

// TestObfuscateMaskVaries guards against a fixed mask making the blob trivially
// decodable and identical run to run.
func TestObfuscateMaskVaries(t *testing.T) {
	const in = "<html><body>same input</body></html>"
	seen := map[string]bool{}
	for i := 0; i < 40; i++ {
		page, err := Obfuscate(in)
		if err != nil {
			t.Fatal(err)
		}
		seen[page] = true
	}
	if len(seen) < 2 {
		t.Errorf("expected the random mask to vary the output across runs, got %d distinct", len(seen))
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

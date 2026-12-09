package evilginx

import (
	"net/url"
	"strings"
	"testing"
)

func TestRoundTripNoBaseKey(t *testing.T) {
	u, _ := url.Parse("https://login.phish.example/lure")
	params := url.Values{}
	params.Set("show", "abc1234")
	AddPhishUrlParams(u, params, "")

	// Exactly one query param was added, under a short random name.
	q := u.Query()
	if len(q) != 1 {
		t.Fatalf("expected 1 lure param, got %d", len(q))
	}
	var val string
	for _, v := range q {
		val = v[0]
	}
	got, ok, err := ExtractPhishUrlParams(val, "")
	if err != nil || !ok {
		t.Fatalf("extract failed: ok=%v err=%v", ok, err)
	}
	if got["show"] != "abc1234" {
		t.Fatalf("round-trip mismatch: %v", got)
	}
	// The rid must not appear in the clear.
	if strings.Contains(u.String(), "abc1234") {
		t.Fatalf("rid leaked in the clear: %s", u.String())
	}
}

func TestRoundTripWithBaseKey(t *testing.T) {
	u, _ := url.Parse("https://login.phish.example/lure")
	params := url.Values{}
	params.Set("show", "Zx9Qw2p")
	AddPhishUrlParams(u, params, "shared-campaign-key")

	var val string
	for _, v := range u.Query() {
		val = v[0]
	}
	got, ok, err := ExtractPhishUrlParams(val, "shared-campaign-key")
	if err != nil || !ok {
		t.Fatalf("extract with base key failed: ok=%v err=%v", ok, err)
	}
	if got["show"] != "Zx9Qw2p" {
		t.Fatalf("round-trip mismatch: %v", got)
	}
	// Wrong base key must not decode cleanly.
	if _, ok2, _ := ExtractPhishUrlParams(val, "wrong-key"); ok2 {
		t.Fatal("wrong base key should not decode")
	}
}

func TestMultipleParams(t *testing.T) {
	u, _ := url.Parse("https://x.example/p")
	params := url.Values{}
	params.Set("show", "rid99")
	params.Set("extra", "y")
	AddPhishUrlParams(u, params, "k")
	var val string
	for _, v := range u.Query() {
		val = v[0]
	}
	got, ok, _ := ExtractPhishUrlParams(val, "k")
	if !ok || got["show"] != "rid99" || got["extra"] != "y" {
		t.Fatalf("multi-param round-trip failed: ok=%v %v", ok, got)
	}
}

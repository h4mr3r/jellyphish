package phishurl

import "testing"

var testKey = []byte("this-is-a-test-key-0123456789")

func TestRoundTrip(t *testing.T) {
	c := NewCodec(testKey)
	cases := []Token{
		{RID: "abc1234", Stage: 0},
		{RID: "Zx9Qw2p", Stage: 3},
		{RID: "preview-1", Stage: 0},
	}
	for _, want := range cases {
		got, err := c.Decode(c.Encode(want))
		if err != nil {
			t.Fatalf("Decode(Encode(%+v)): %v", want, err)
		}
		if got != want {
			t.Fatalf("round-trip mismatch: got %+v want %+v", got, want)
		}
	}
}

func TestTokenHasNoFixedQueryParam(t *testing.T) {
	// The token must be a single path-safe string with no `rid=`/`show=` tell.
	tok := NewCodec(testKey).Encode(Token{RID: "abc1234", Stage: 0})
	for _, bad := range []string{"rid=", "show=", "?", "&", "/"} {
		if contains(tok, bad) {
			t.Fatalf("token %q must not contain %q", tok, bad)
		}
	}
}

func TestTamperedSignatureRejected(t *testing.T) {
	c := NewCodec(testKey)
	tok := c.Encode(Token{RID: "abc1234", Stage: 1})
	payload, _, _ := cut(tok, tokenSep)
	// Flip the first character of the signature, which carries real signature
	// bits (unlike the final char, whose low bits are unused padding).
	b := []byte(tok)
	i := len(payload) + len(tokenSep)
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	if _, err := c.Decode(string(b)); err == nil {
		t.Fatal("tampered signature must be rejected")
	}
}

func TestTamperedPayloadRejected(t *testing.T) {
	c := NewCodec(testKey)
	tok := c.Encode(Token{RID: "abc1234", Stage: 1})
	payload, sig, _ := cut(tok, tokenSep)
	// Re-sign nothing: swap the payload for a different rid, keep the old sig.
	forged := enc.EncodeToString([]byte("victim9:9")) + tokenSep + sig
	if _, err := c.Decode(forged); err == nil {
		t.Fatalf("forged payload must be rejected (payload was %q)", payload)
	}
}

func TestWrongKeyRejected(t *testing.T) {
	tok := NewCodec(testKey).Encode(Token{RID: "abc1234", Stage: 0})
	other := NewCodec([]byte("a-different-deployment-key-9999"))
	if _, err := other.Decode(tok); err != ErrSignature {
		t.Fatalf("expected ErrSignature for wrong key, got %v", err)
	}
}

func TestLinkPath(t *testing.T) {
	tok := "abc.def"
	// No prefix: the token stands alone.
	if got := NewCodec(testKey).LinkPath(tok); got != tok {
		t.Fatalf("LinkPath without prefix = %q, want %q", got, tok)
	}
	// With a prefix (stray slashes trimmed): prefix/token.
	Configure(testKey, "/account/")
	defer func() { Default = nil }()
	if got := Default.LinkPath(tok); got != "account/"+tok {
		t.Fatalf("LinkPath with prefix = %q, want %q", got, "account/"+tok)
	}
	if Default.Prefix() != "/account/" {
		t.Fatalf("Prefix() = %q", Default.Prefix())
	}
}

func TestMalformedRejected(t *testing.T) {
	c := NewCodec(testKey)
	for _, s := range []string{"", ".", "onlyonepart", "a.b.c", "!!!.???"} {
		if _, err := c.Decode(s); err == nil {
			t.Fatalf("expected error for malformed token %q", s)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// Package phishurl encodes and verifies the opaque, signed tokens that identify
// a recipient (and their position in a multi-stage landing scenario) inside a
// phishing URL.
//
// Stock GoPhish — and JellyPhish today — carry the recipient id in a fixed query
// parameter (`?rid=` / `?show=`) as a short, unsigned string. That is easy for a
// mail gateway to fingerprint, easy to enumerate, and forgeable: any 7-character
// value reaches a database lookup. This package replaces that with a token that:
//
//   - is HMAC-signed, so forged or scanner-fabricated tokens are rejected in
//     constant time without touching the database;
//   - carries the stage index, so a single recipient walks a multi-URI flow with
//     stage-specific, tamper-evident links (a recipient cannot skip stages by
//     editing the URL);
//   - is URL-path-safe and opaque, so it can live in a natural-looking path
//     segment instead of a tell-tale query parameter.
package phishurl

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// sigBytes is how many bytes of the HMAC are retained. 10 bytes (80 bits) makes
// forgery infeasible while keeping the token short; the token guards simulation
// routing, not a high-value secret.
const sigBytes = 10

// tokenSep separates the payload from the signature. It is not part of the
// base64url alphabet, so it never collides with encoded data.
const tokenSep = "."

var (
	// ErrMalformed indicates the token is not structurally valid.
	ErrMalformed = errors.New("phishurl: malformed token")
	// ErrSignature indicates the token's signature did not verify.
	ErrSignature = errors.New("phishurl: signature mismatch")
)

var enc = base64.RawURLEncoding

// Token is the decoded contents of a phishing URL identifier.
type Token struct {
	RID   string
	Stage int
}

// Codec signs and verifies tokens with a per-deployment key, and knows the
// optional path prefix that generated links use.
type Codec struct {
	key    []byte
	prefix string
}

// NewCodec returns a Codec that signs tokens with the given key. The key should
// be at least 16 bytes of unpredictable data and is unique per deployment.
func NewCodec(key []byte) *Codec {
	return &Codec{key: key}
}

// Prefix returns the configured path prefix (may be empty).
func (c *Codec) Prefix() string { return c.prefix }

// LinkPath returns the URL path portion carrying a token: the optional prefix
// followed by the token, e.g. "account/<token>", or just "<token>" when no
// prefix is set. Combined with a decorative stage slug this yields links that
// read like an ordinary site path.
func (c *Codec) LinkPath(token string) string {
	if p := strings.Trim(c.prefix, "/"); p != "" {
		return p + "/" + token
	}
	return token
}

// Default is the process-wide codec. It is nil until Configure is called, in
// which case path-token URLs are disabled and the deployment falls back to the
// legacy recipient query parameter.
var Default *Codec

// Configure sets the process-wide codec from the given key and path prefix. It
// must be called once at startup, before the servers begin handling requests.
func Configure(key []byte, prefix string) {
	Default = &Codec{key: key, prefix: prefix}
}

// Enabled reports whether path-token URLs are active.
func Enabled() bool {
	return Default != nil
}

// Encode returns the signed, path-safe token string for t.
func (c *Codec) Encode(t Token) string {
	payload := enc.EncodeToString([]byte(t.RID + ":" + strconv.Itoa(t.Stage)))
	sig := enc.EncodeToString(c.sign(payload))
	return payload + tokenSep + sig
}

// Decode verifies s and returns its contents. It returns ErrSignature if the
// signature does not match (including a wrong key) and ErrMalformed if the token
// is structurally invalid.
func (c *Codec) Decode(s string) (Token, error) {
	payload, sig, ok := cut(s, tokenSep)
	if !ok || payload == "" || sig == "" {
		return Token{}, ErrMalformed
	}
	gotSig, err := enc.DecodeString(sig)
	if err != nil {
		return Token{}, ErrMalformed
	}
	if !hmac.Equal(gotSig, c.sign(payload)) {
		return Token{}, ErrSignature
	}
	raw, err := enc.DecodeString(payload)
	if err != nil {
		return Token{}, ErrMalformed
	}
	ridPart, stagePart, ok := cutLast(string(raw), ":")
	if !ok || ridPart == "" {
		return Token{}, ErrMalformed
	}
	stage, err := strconv.Atoi(stagePart)
	if err != nil || stage < 0 {
		return Token{}, ErrMalformed
	}
	return Token{RID: ridPart, Stage: stage}, nil
}

// sign returns the truncated HMAC-SHA256 of the payload string.
func (c *Codec) sign(payload string) []byte {
	mac := hmac.New(sha256.New, c.key)
	mac.Write([]byte(payload))
	return mac.Sum(nil)[:sigBytes]
}

// cut splits s around the first occurrence of sep (strings.Cut, reimplemented
// for the module's Go 1.13 baseline).
func cut(s, sep string) (before, after string, found bool) {
	if i := strings.Index(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

// cutLast splits s around the last occurrence of sep.
func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

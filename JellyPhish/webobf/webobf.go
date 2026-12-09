// Package webobf obfuscates rendered landing-page HTML so that a static
// analyzer — a mail-gateway URL scanner, a sandbox that fetches but does not
// execute JavaScript, a crawler — cannot read the phishing content, form
// fields, or brand terms from the raw response. The real HTML is XOR-masked,
// base64-encoded, and chunked into an opaque blob; a small JS bootstrap in the
// served shell reassembles and writes the document client-side. A real browser
// runs the bootstrap and renders the page exactly as before.
//
// This is an authorized-engagement evasion aid: it emulates the content-
// smuggling real adversaries use to defeat static content inspection of the
// customer's own controls. It is deliberately lightweight (a single-byte mask +
// base64, not encryption) — the goal is to defeat static string/keyword scanning
// of the delivered body, not to withstand a determined analyst who runs the JS.
package webobf

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
)

// chunkSize is the length of each base64 fragment the blob is split into, so the
// payload is an array of short strings joined at runtime rather than one long,
// obviously-base64 literal.
const chunkSize = 64

// EncodePayload masks rendered HTML with a per-call random byte, base64-encodes
// it, and returns it as a JavaScript array-of-chunks literal (e.g. `["ab","cd"]`)
// together with the mask. Callers embed the literal and mask in a page whose JS
// joins the chunks, base64-decodes, unmasks, and UTF-8-decodes to recover the
// HTML. It is shared by Obfuscate here and by the interstitial package so both
// use one masking scheme.
func EncodePayload(htmlBody string) (chunks string, mask byte, err error) {
	maskBuf := make([]byte, 1)
	if _, err := rand.Read(maskBuf); err != nil {
		return "", 0, fmt.Errorf("webobf: read random mask: %w", err)
	}
	mask = maskBuf[0]

	raw := []byte(htmlBody)
	masked := make([]byte, len(raw))
	for i := range raw {
		masked[i] = raw[i] ^ mask
	}
	enc := base64.StdEncoding.EncodeToString(masked)

	// Split the base64 into short chunks assembled at runtime.
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < len(enc); i += chunkSize {
		end := i + chunkSize
		if end > len(enc) {
			end = len(enc)
		}
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('"')
		b.WriteString(enc[i:end])
		b.WriteByte('"')
	}
	b.WriteByte(']')
	return b.String(), mask, nil
}

// Obfuscate wraps rendered HTML in a self-contained bootstrap document. The
// returned string is a complete HTML page: no external requests, all decoding
// logic inline. It never returns an error for empty input — an empty body yields
// a valid (empty) reassembled document.
func Obfuscate(htmlBody string) (string, error) {
	chunks, mask, err := EncodePayload(htmlBody)
	if err != nil {
		return "", err
	}
	// The bootstrap: join chunks → base64-decode → unmask → UTF-8 decode → write.
	// TextDecoder handles multibyte UTF-8 correctly after the byte-level unmask.
	return fmt.Sprintf(bootstrap, chunks, mask), nil
}

const bootstrap = `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head><body><script>
(function(){
var p=%s.join(""),k=%d,b=atob(p),n=b.length,a=new Uint8Array(n);
for(var i=0;i<n;i++){a[i]=b.charCodeAt(i)^k;}
var h=new TextDecoder("utf-8").decode(a);
document.open();document.write(h);document.close();
})();
</script></body></html>`

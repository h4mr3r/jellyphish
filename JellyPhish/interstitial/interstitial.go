// Package interstitial wraps a rendered landing page in a "checking your
// browser" challenge page — the pattern real adversaries (and CDNs) use — that
// reveals the real content only after the client demonstrates it is an actual
// interactive browser: it must execute JavaScript, run the event loop across
// several timer ticks, satisfy a browser-environment assertion, and wait out a
// short timing gate. A no-JS scanner sees only the challenge shell and an opaque
// blob; a fast link-prefetcher that fetches-and-discards never waits long enough
// to reveal anything; a real browser passes in well under a second.
//
// The revealed content is carried with the same mask/base64 scheme as the
// webobf package (reused via webobf.EncodePayload), so the landing HTML — form
// fields, brand terms — is never present in the served body in the clear.
//
// This is an authorized-engagement control, bound by the same guardrails as the
// other landing gates (kill switch, audit, scope) and opt-in per campaign. The
// timing gate is a coarse anti-sandbox/anti-prefetch measure, not a cryptographic
// proof of work; its purpose is to require genuine browser execution, not to
// impose meaningful cost.
package interstitial

import (
	"fmt"

	"github.com/gophish/gophish/webobf"
)

// defaultDelayMS is how long the challenge waits (across event-loop ticks) before
// revealing content. Long enough to outlast a fetch-and-discard scanner, short
// enough to be imperceptible to a human who has just clicked a link.
const defaultDelayMS = 600

// Wrap returns a complete challenge page that reveals htmlBody once the browser
// check passes. It never returns an error for empty input.
func Wrap(htmlBody string) (string, error) {
	chunks, mask, err := webobf.EncodePayload(htmlBody)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(challengePage, chunks, mask, defaultDelayMS), nil
}

// challengePage is the served shell. %s = payload chunk array, %d = mask,
// %d = delay in ms. It is intentionally plain and generic so it reads like an
// ordinary interstitial rather than a tool-specific probe.
const challengePage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Checking your browser…</title><style>
html,body{height:100%%;margin:0}
body{display:flex;align-items:center;justify-content:center;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;background:#f5f6f7;color:#444}
.box{text-align:center}
.spin{width:34px;height:34px;margin:0 auto 14px;border:3px solid #ddd;border-top-color:#888;border-radius:50%%;animation:s 1s linear infinite}
@keyframes s{to{transform:rotate(360deg)}}
.msg{font-size:14px}
</style></head><body>
<div class="box"><div class="spin"></div><div class="msg">Checking your browser before you continue…</div></div>
<script>
(function(){
var p=%s,k=%d,delay=%d;
function reveal(){
  try{
    var b=atob(p.join("")),n=b.length,a=new Uint8Array(n);
    for(var i=0;i<n;i++){a[i]=b.charCodeAt(i)^k;}
    var h=new TextDecoder("utf-8").decode(a);
    document.open();document.write(h);document.close();
  }catch(e){}
}
// Browser-environment assertion: a headless stub or non-browser fetcher that
// evaluates the script will typically fail one of these.
if(typeof window==="undefined"||typeof document==="undefined"||!document.documentElement){return;}
var ua=(navigator&&navigator.userAgent)||"";
if(!ua){return;}
// Timing gate spread across event-loop ticks, with a little arithmetic work so a
// trivial synchronous eval cannot short-circuit it. Reveals after the delay.
var t0=Date.now(),acc=0;
function tick(){
  for(var i=0;i<50000;i++){acc=(acc*1664525+1013904223)&0xffffffff;}
  if(Date.now()-t0<delay){setTimeout(tick,30);}else{reveal();}
}
setTimeout(tick,30);
})();
</script></body></html>`

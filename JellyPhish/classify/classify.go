// Package classify scores an inbound phishing-server request on how bot-like it
// looks, fusing several signals instead of matching the User-Agent string alone.
// A real browser and an automated URL scanner differ across many dimensions —
// header coherence, client hints, Sec-Fetch metadata, and (when a fronting proxy
// supplies it) the TLS JA3 fingerprint. UA substrings (the job of the botfilter
// package) are only one, low-weight signal here and are trivially spoofed.
//
// The scorer produces a suspicion score in [0,100]. When the score meets the
// configured threshold the request is treated as automated: the caller serves
// the benign page and records no event, exactly like the other landing gates.
//
// This is an authorized-engagement control. It emulates how real adversaries
// separate genuine targets from the customer's own scanners/sandboxes so the
// simulation measures true human exposure; it is bound by the same guardrails as
// every other gate (kill switch, audit, scope) and is opt-in and fail-open: with
// classification disabled, every request is allowed.
package classify

import (
	"net/http"
	"strings"
	"sync"
)

// Signals is the transport/application-layer evidence extracted from a request.
// It is a plain struct so the scorer is a pure function the tests drive directly,
// independent of net/http.
type Signals struct {
	UserAgent      string
	Accept         string
	AcceptLanguage string
	AcceptEncoding string
	SecFetchMode   string
	SecFetchUser   string
	SecChUA        string
	JA3            string // TLS fingerprint, empty unless a fronting proxy supplies it
	Datacenter     bool   // client IP resolves to a hosting/datacenter ASN
	KnownScannerUA bool   // the botfilter UA classifier already flagged this UA
}

// Reason pairs a human-readable signal name with the points it contributed, so a
// decision can be logged and tuned rather than being an opaque number.
type Reason struct {
	Signal string
	Points int
}

// browserFamilies are the tokens a genuine desktop/mobile browser UA contains.
// We only apply "a browser should also send X" penalties when the UA claims to
// be one of these — a self-identified bot is the botfilter's job, not ours.
var browserFamilies = []string{"Chrome/", "Firefox/", "Safari/", "Edg/", "OPR/"}

func claimsBrowser(ua string) bool {
	for _, f := range browserFamilies {
		if strings.Contains(ua, f) {
			return true
		}
	}
	return false
}

// knownBadJA3 seeds a few JA3 hashes associated with common non-browser HTTP
// clients. It is intentionally small; operators extend it via config. A JA3 that
// is present but not in this set neither adds nor removes suspicion on its own.
var knownBadJA3 = map[string]bool{
	// python-requests / urllib3 (illustrative seed values)
	"a0e9f5d64349fb13191bc781f81f42e1": true,
	// curl
	"456523fc94726331a4d5a2e1d40b2cd7": true,
	// Go net/http default client
	"3fed133de60c35724739b913924b6c24": true,
}

// ScoreRequest fuses the signals into a suspicion score in [0,100] and returns
// the contributing reasons. Higher means more bot-like. The function is pure.
func ScoreRequest(s Signals) (int, []Reason) {
	score := 0
	var reasons []Reason
	add := func(name string, pts int) {
		score += pts
		reasons = append(reasons, Reason{Signal: name, Points: pts})
	}

	ua := strings.TrimSpace(s.UserAgent)
	switch {
	case ua == "":
		add("empty-user-agent", 60)
	case s.KnownScannerUA:
		add("known-scanner-ua", 80)
	}

	browser := claimsBrowser(ua)
	if browser {
		// A real browser navigation carries these; their absence alongside a
		// browser UA is the tell that something is replaying a spoofed UA.
		if strings.TrimSpace(s.Accept) == "" {
			add("browser-ua-no-accept", 30)
		} else if s.Accept == "*/*" {
			// Browsers send a rich Accept for document loads; */* is the shape
			// HTTP libraries (curl, requests) send.
			add("browser-ua-wildcard-accept", 15)
		}
		if strings.TrimSpace(s.AcceptLanguage) == "" {
			add("browser-ua-no-accept-language", 20)
		}
		if strings.TrimSpace(s.AcceptEncoding) == "" {
			add("browser-ua-no-accept-encoding", 10)
		}
		// Modern Chromium (Chrome/Edge) sends UA client hints and Sec-Fetch
		// metadata on a top-level navigation. Missing both, with a Chromium UA,
		// points at a headless or forged client.
		chromium := strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Edg/")
		if chromium && strings.TrimSpace(s.SecChUA) == "" && strings.TrimSpace(s.SecFetchMode) == "" {
			add("chromium-ua-no-client-hints", 25)
		}
	}

	if s.JA3 != "" && knownBadJA3[strings.ToLower(s.JA3)] {
		add("known-bad-ja3", 80)
	}
	if s.Datacenter {
		add("datacenter-asn", 25)
	}

	// Negative (human-ward) signals: a genuine user-initiated navigation.
	if s.SecFetchUser == "?1" {
		add("sec-fetch-user-navigation", -20)
	}
	if strings.TrimSpace(s.SecChUA) != "" {
		add("client-hints-present", -10)
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	return score, reasons
}

// Filter holds the runtime configuration for classification.
type Filter struct {
	mu           sync.RWMutex
	enabled      bool
	threshold    int
	trustProxy   bool
	extraBadJA3  map[string]bool
	dcResolver   func(ip string) bool // optional datacenter/ASN lookup
	scannerUACls func(ua string) bool // optional bridge to the botfilter UA classifier
}

// Default is the package-level filter the phishing server consults.
var Default = &Filter{}

// Configure sets up the default filter. threshold is the suspicion score
// (0-100) at or above which a request is treated as automated. trustProxyJA3
// controls whether a JA3 value supplied by a trusted fronting proxy header is
// honored. extraBadJA3 augments the built-in known-bad set. Passing enabled
// false disables classification entirely (every request allowed).
func Configure(enabled bool, threshold int, trustProxyJA3 bool, extraBadJA3 []string) {
	Default.mu.Lock()
	defer Default.mu.Unlock()
	Default.enabled = enabled
	if threshold <= 0 {
		threshold = 60
	}
	Default.threshold = threshold
	Default.trustProxy = trustProxyJA3
	Default.extraBadJA3 = make(map[string]bool, len(extraBadJA3))
	for _, h := range extraBadJA3 {
		Default.extraBadJA3[strings.ToLower(strings.TrimSpace(h))] = true
	}
}

// SetDatacenterResolver installs an optional function that reports whether a
// client IP belongs to a hosting/datacenter ASN. Left unset, the datacenter
// signal never fires.
func (f *Filter) SetDatacenterResolver(fn func(ip string) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.dcResolver = fn
}

// SetScannerUAClassifier bridges the botfilter UA classifier in as one signal.
func (f *Filter) SetScannerUAClassifier(fn func(ua string) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scannerUACls = fn
}

// Enabled reports whether classification is active.
func (f *Filter) Enabled() bool {
	if f == nil {
		return false
	}
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.enabled
}

// ja3Header is the header a fronting proxy uses to pass the computed TLS JA3
// fingerprint through to the application.
const ja3Header = "X-JA3"

// signalsFrom builds Signals from an HTTP request and the filter's resolvers.
func (f *Filter) signalsFrom(r *http.Request, clientIP string) Signals {
	s := Signals{
		UserAgent:      r.Header.Get("User-Agent"),
		Accept:         r.Header.Get("Accept"),
		AcceptLanguage: r.Header.Get("Accept-Language"),
		AcceptEncoding: r.Header.Get("Accept-Encoding"),
		SecFetchMode:   r.Header.Get("Sec-Fetch-Mode"),
		SecFetchUser:   r.Header.Get("Sec-Fetch-User"),
		SecChUA:        r.Header.Get("Sec-Ch-Ua"),
	}
	if f.trustProxy {
		s.JA3 = r.Header.Get(ja3Header)
	}
	if f.dcResolver != nil && clientIP != "" {
		s.Datacenter = f.dcResolver(clientIP)
	}
	if f.scannerUACls != nil {
		s.KnownScannerUA = f.scannerUACls(s.UserAgent)
	}
	return s
}

// score applies the config-provided extra known-bad JA3 set on top of the pure
// scorer, so operator-supplied fingerprints count.
func (f *Filter) score(s Signals) (int, []Reason) {
	sc, reasons := ScoreRequest(s)
	if s.JA3 != "" {
		f.mu.RLock()
		bad := f.extraBadJA3[strings.ToLower(s.JA3)]
		f.mu.RUnlock()
		// Only add if the pure scorer didn't already flag this JA3.
		if bad && !containsSignal(reasons, "known-bad-ja3") {
			sc += 80
			if sc > 100 {
				sc = 100
			}
			reasons = append(reasons, Reason{Signal: "config-bad-ja3", Points: 80})
		}
	}
	return sc, reasons
}

func containsSignal(rs []Reason, name string) bool {
	for _, r := range rs {
		if r.Signal == name {
			return true
		}
	}
	return false
}

// Suspicious reports whether the request scores at or above the threshold. When
// classification is disabled it always returns false (fail-open). The second
// return value is the score and the third the reasons, for logging.
func (f *Filter) Suspicious(r *http.Request, clientIP string) (bool, int, []Reason) {
	if !f.Enabled() {
		return false, 0, nil
	}
	f.mu.RLock()
	threshold := f.threshold
	f.mu.RUnlock()
	s := f.signalsFrom(r, clientIP)
	score, reasons := f.score(s)
	return score >= threshold, score, reasons
}

package classify

import (
	"net/http/httptest"
	"testing"
)

const chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

// A realistic Chrome navigation should score low (human).
func TestScoreRealBrowserLow(t *testing.T) {
	s := Signals{
		UserAgent:      chromeUA,
		Accept:         "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		AcceptLanguage: "en-US,en;q=0.9",
		AcceptEncoding: "gzip, deflate, br",
		SecFetchMode:   "navigate",
		SecFetchUser:   "?1",
		SecChUA:        `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`,
	}
	score, reasons := ScoreRequest(s)
	if score >= 60 {
		t.Errorf("real browser scored %d (reasons %+v), expected < 60", score, reasons)
	}
}

// A python-requests-style client with a browser UA but no browser headers should
// score high (bot).
func TestScoreLibraryHigh(t *testing.T) {
	s := Signals{
		UserAgent: chromeUA, // spoofed browser UA
		Accept:    "*/*",    // library shape
	}
	score, _ := ScoreRequest(s)
	if score < 60 {
		t.Errorf("spoofed-UA library scored %d, expected >= 60", score)
	}
}

func TestScoreEmptyUAHigh(t *testing.T) {
	score, _ := ScoreRequest(Signals{})
	if score < 60 {
		t.Errorf("empty UA scored %d, expected >= 60", score)
	}
}

func TestScoreKnownScannerUA(t *testing.T) {
	score, _ := ScoreRequest(Signals{UserAgent: "SomeSandbox/1.0", KnownScannerUA: true})
	if score < 60 {
		t.Errorf("known scanner UA scored %d, expected >= 60", score)
	}
}

func TestScoreKnownBadJA3(t *testing.T) {
	// A browser-looking request but with a known HTTP-library JA3 must be caught.
	s := Signals{
		UserAgent:      chromeUA,
		Accept:         "text/html",
		AcceptLanguage: "en-US",
		AcceptEncoding: "gzip",
		SecChUA:        `"Chromium";v="120"`,
		SecFetchMode:   "navigate",
		JA3:            "3fed133de60c35724739b913924b6c24", // Go net/http seed
	}
	score, reasons := ScoreRequest(s)
	if score < 60 {
		t.Errorf("known-bad JA3 scored %d (reasons %+v), expected >= 60", score, reasons)
	}
}

func TestScoreClamped(t *testing.T) {
	s := Signals{UserAgent: "", KnownScannerUA: true, Datacenter: true, JA3: "3fed133de60c35724739b913924b6c24"}
	score, _ := ScoreRequest(s)
	if score > 100 || score < 0 {
		t.Errorf("score %d out of [0,100]", score)
	}
}

// Filter integration: disabled ⇒ never suspicious (fail-open).
func TestFilterDisabledFailOpen(t *testing.T) {
	Configure(false, 60, false, nil)
	r := httptest.NewRequest("GET", "/", nil)
	if sus, _, _ := Default.Suspicious(r, "1.2.3.4"); sus {
		t.Errorf("disabled filter reported suspicious")
	}
}

func TestFilterEnabledCatchesLibrary(t *testing.T) {
	Configure(true, 60, false, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", "python-requests/2.31.0")
	r.Header.Set("Accept", "*/*")
	// bridge the botfilter classifier for the UA signal
	Default.SetScannerUAClassifier(func(ua string) bool { return true })
	sus, score, reasons := Default.Suspicious(r, "1.2.3.4")
	if !sus {
		t.Errorf("expected python-requests to be flagged; score=%d reasons=%+v", score, reasons)
	}
}

func TestFilterConfigBadJA3(t *testing.T) {
	Configure(true, 60, true, []string{"DEADBEEFdeadbeef00000000deadbeef"})
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", chromeUA)
	r.Header.Set("Accept", "text/html")
	r.Header.Set("Accept-Language", "en-US")
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("Sec-Ch-Ua", `"Chromium";v="120"`)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("X-JA3", "deadbeefdeadbeef00000000deadbeef")
	if sus, score, reasons := Default.Suspicious(r, ""); !sus {
		t.Errorf("expected config-provided bad JA3 to flag; score=%d reasons=%+v", score, reasons)
	}
	// Reset so other packages/tests see a clean default.
	Configure(false, 60, false, nil)
}

func TestFilterDatacenterResolver(t *testing.T) {
	Configure(true, 60, false, nil)
	Default.SetScannerUAClassifier(nil)
	Default.SetDatacenterResolver(func(ip string) bool { return ip == "203.0.113.9" })
	// A borderline-but-otherwise-plausible request tipped over by datacenter origin.
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("User-Agent", chromeUA)
	r.Header.Set("Accept", "*/*") // +15
	// no accept-language (+20), no accept-encoding (+10), no client hints (+25) => 70
	if sus, _, _ := Default.Suspicious(r, "203.0.113.9"); !sus {
		t.Errorf("expected datacenter-origin borderline request to be flagged")
	}
	Configure(false, 60, false, nil)
}

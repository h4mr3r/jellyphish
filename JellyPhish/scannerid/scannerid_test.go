package scannerid

import "testing"

const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"

func TestNamedVendors(t *testing.T) {
	cases := map[string]string{
		"Mozilla/5.0 (compatible; ProofpointURLDefense)": "Proofpoint",
		"Mimecast Link Scanner":                          "Mimecast",
		"BarracudaCentral/1.0":                           "Barracuda",
		"Mozilla/5.0 (compatible; safelinks-proxy/1.0)":  "Microsoft Safe Links",
		"Mozilla/5.0 (compatible; BingPreview/1.0b)":     "Microsoft Bing",
		"urlscan.io":      "urlscan.io",
		"VirusTotalCloud": "VirusTotal",
	}
	for ua, vendor := range cases {
		det := Classify(ua)
		if !det.Automated {
			t.Errorf("%q: expected automated", ua)
		}
		if det.Vendor != vendor {
			t.Errorf("%q: vendor = %q, want %q", ua, det.Vendor, vendor)
		}
		if det.Reason == "" {
			t.Errorf("%q: expected a reason", ua)
		}
	}
}

func TestGenericAutomation(t *testing.T) {
	for _, ua := range []string{
		"curl/8.1.2", "python-requests/2.31", "Go-http-client/1.1",
		"HeadlessChrome/120", "Googlebot/2.1", "Slackbot-LinkExpanding 1.0",
	} {
		if !Classify(ua).Automated {
			t.Errorf("%q: expected automated", ua)
		}
	}
}

func TestEmptyUserAgentIsAutomated(t *testing.T) {
	det := Classify("")
	if !det.Automated || det.Vendor != "Unknown" {
		t.Errorf("empty UA: got %+v, want automated Unknown", det)
	}
}

func TestRealBrowsersAreHuman(t *testing.T) {
	for _, ua := range []string{
		chrome,
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
	} {
		det := Classify(ua)
		if det.Automated {
			t.Errorf("%q: expected human, got vendor %q", ua, det.Vendor)
		}
		if det.Vendor != "" {
			t.Errorf("%q: vendor = %q, want empty", ua, det.Vendor)
		}
	}
}

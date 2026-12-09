// Package scannerid classifies a User-Agent as automated tooling (a mail-
// security scanner, sandbox, crawler, or HTTP library) versus a human browser,
// and labels the vendor/tool when it can. It is the in-app port of JellyReporter's
// detect.py, so the report's automation columns match the previous Python output.
//
// This is post-hoc labeling of events JellyPhish already recorded; it changes
// nothing about capture. For scanner hits to be labeled here rather than dropped,
// run campaigns with the scanner_filter/classifier gates off (otherwise those
// requests never reach a landing event to label).
package scannerid

import "strings"

// signature pairs a lowercased User-Agent substring with a vendor/tool label.
// Ordered most-specific first so a named vendor wins over a generic match.
type signature struct {
	needle string
	vendor string
}

var signatures = []signature{
	// Mail security gateways / URL-rewriting proxies.
	{"proofpoint", "Proofpoint"},
	{"urldefense", "Proofpoint URL Defense"},
	{"mimecast", "Mimecast"},
	{"barracuda", "Barracuda"},
	{"forcepoint", "Forcepoint"},
	{"websense", "Forcepoint"},
	{"ironport", "Cisco IronPort"},
	{"cisco", "Cisco"},
	{"cortex", "Palo Alto Cortex"},
	{"paloalto", "Palo Alto"},
	{"safelinks", "Microsoft Safe Links"},
	{"bingpreview", "Microsoft Bing"},
	{"microsoft", "Microsoft"},
	{"trendmicro", "Trend Micro"},
	{"trend micro", "Trend Micro"},
	{"symantec", "Symantec"},
	{"messagelabs", "Symantec MessageLabs"},
	{"broadcom", "Symantec / Broadcom"},
	{"sophos", "Sophos"},
	{"bitdefender", "Bitdefender"},
	{"mcafee", "McAfee"},
	{"fireeye", "FireEye"},
	{"fsecure", "F-Secure"},
	{"kaspersky", "Kaspersky"},
	// URL analysis / reputation services.
	{"virustotal", "VirusTotal"},
	{"urlscan", "urlscan.io"},
	{"safebrowsing", "Google Safe Browsing"},
	{"googlebot", "Googlebot"},
	{"cloudflare", "Cloudflare"},
	// Link-unfurling bots.
	{"slackbot", "Slack"},
	{"facebookexternalhit", "Facebook"},
	{"whatsapp", "WhatsApp"},
	{"telegrambot", "Telegram"},
	{"discordbot", "Discord"},
	// Generic automation / sandboxes.
	{"curl/", "curl"},
	{"wget", "wget"},
	{"python-requests", "Python requests"},
	{"python-urllib", "Python urllib"},
	{"go-http-client", "Go HTTP client"},
	{"libwww", "libwww"},
	{"java/", "Java"},
	{"okhttp", "OkHttp"},
	{"headlesschrome", "Headless Chrome"},
	{"headless", "Headless browser"},
	{"phantomjs", "PhantomJS"},
	{"puppeteer", "Puppeteer"},
	{"playwright", "Playwright"},
	{"selenium", "Selenium"},
	{"crawler", "Crawler"},
	{"spider", "Spider"},
	{"bot", "Bot"},
	{"scan", "Scanner"},
	{"preview", "Link preview"},
	{"monitor", "Monitor"},
}

// Detection is the result of classifying a User-Agent.
type Detection struct {
	Automated bool
	Vendor    string // "" when human
	Reason    string
}

// Classify reports whether a User-Agent belongs to automated tooling and, if so,
// labels the vendor/tool. An empty User-Agent is treated as automated ("Unknown").
func Classify(userAgent string) Detection {
	ua := strings.ToLower(strings.TrimSpace(userAgent))
	if ua == "" {
		return Detection{Automated: true, Vendor: "Unknown", Reason: "empty User-Agent"}
	}
	for _, s := range signatures {
		if strings.Contains(ua, s.needle) {
			// Mirror the Python reason string: User-Agent contains 'needle'.
			return Detection{Automated: true, Vendor: s.vendor, Reason: "User-Agent contains '" + s.needle + "'"}
		}
	}
	return Detection{Automated: false}
}

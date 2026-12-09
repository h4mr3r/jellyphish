// Package botfilter classifies incoming phishing-server requests as automated
// scanners (mail-gateway URL checkers, sandboxes, crawlers) versus genuine
// human traffic, based on the User-Agent.
//
// Real adversaries — and real targets — reach a landing page from a browser.
// Mail security products frequently pre-fetch links to inspect them, which in a
// naive setup records a false "Clicked Link" and shows the phishing content to
// the scanner. When enabled, this filter lets the phishing server return a
// benign response to those requests and record no event, so click metrics
// reflect people and the simulation content isn't handed to a scanner.
//
// It is opt-in: substring matching on User-Agent is a heuristic that can both
// miss a disguised scanner and, rarely, match an unusual real device, so it is
// disabled unless explicitly configured.
package botfilter

import "strings"

// defaultPatterns are lowercased User-Agent substrings that indicate an
// automated client rather than a person using a browser. They are chosen to be
// unlikely to appear in a normal browser's User-Agent.
var defaultPatterns = []string{
	"bot", "crawler", "spider", "slurp", "scan",
	"curl", "wget", "libwww", "java/", "okhttp",
	"python-requests", "python-urllib", "go-http-client",
	"headless", "phantomjs", "puppeteer", "playwright", "selenium",
	"facebookexternalhit", "bingpreview", "linkpreview", "preview",
	"proofpoint", "mimecast", "barracuda", "forcepoint", "fireeye",
	"paloalto", "cortex", "urldefense", "safelinks", "virustotal", "gtmetrix",
}

// Filter decides whether a request looks like an automated scanner.
type Filter struct {
	enabled    bool
	blockEmpty bool
	patterns   []string
}

// Default is the process-wide filter. Its zero value is disabled.
var Default = &Filter{}

// New builds a Filter from the default patterns plus any extra substrings.
func New(enabled, blockEmpty bool, extra []string) *Filter {
	patterns := make([]string, 0, len(defaultPatterns)+len(extra))
	patterns = append(patterns, defaultPatterns...)
	for _, p := range extra {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" {
			patterns = append(patterns, p)
		}
	}
	return &Filter{enabled: enabled, blockEmpty: blockEmpty, patterns: patterns}
}

// Configure sets the process-wide filter. Call once at startup.
func Configure(enabled, blockEmpty bool, extra []string) {
	Default = New(enabled, blockEmpty, extra)
}

// Enabled reports whether filtering is active.
func (f *Filter) Enabled() bool { return f != nil && f.enabled }

// IsScanner reports whether the User-Agent looks like an automated scanner.
// It always returns false when the filter is disabled.
func (f *Filter) IsScanner(userAgent string) bool {
	if f == nil || !f.enabled {
		return false
	}
	ua := strings.ToLower(strings.TrimSpace(userAgent))
	if ua == "" {
		return f.blockEmpty
	}
	for _, p := range f.patterns {
		if strings.Contains(ua, p) {
			return true
		}
	}
	return false
}

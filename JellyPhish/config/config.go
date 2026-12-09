package config

import (
	"encoding/json"
	"fmt"
	"io/ioutil"
	"strings"
	"time"

	log "github.com/gophish/gophish/logger"
)

// AdminServer represents the Admin server configuration details
type AdminServer struct {
	ListenURL            string   `json:"listen_url"`
	UseTLS               bool     `json:"use_tls"`
	CertPath             string   `json:"cert_path"`
	KeyPath              string   `json:"key_path"`
	CSRFKey              string   `json:"csrf_key"`
	AllowedInternalHosts []string `json:"allowed_internal_hosts"`
	TrustedOrigins       []string `json:"trusted_origins"`
}

// PhishServer represents the Phish server configuration details
type PhishServer struct {
	ListenURL string `json:"listen_url"`
	UseTLS    bool   `json:"use_tls"`
	CertPath  string `json:"cert_path"`
	KeyPath   string `json:"key_path"`
	// TLSProfile shapes the HTTPS listener's TLS to resemble a chosen server
	// profile ("modern", "intermediate", "legacy"); empty uses the default.
	TLSProfile string `json:"tls_profile"`
}

// Fingerprint holds the strings that would otherwise identify the software
// behind the phishing and admin servers. Making these configurable per exercise
// lets operators reduce the tool's network fingerprint during authorized
// engagements. Any field left empty falls back to the built-in default.
type Fingerprint struct {
	ServerName      string `json:"server_name"`      // transparency response + X-Mailer/X-Server
	ServerHeader    string `json:"server_header"`    // HTTP Server header on phishing responses
	RobotsContent   string `json:"robots_content"`   // body served at /robots.txt
	ContactHeader   string `json:"contact_header"`   // email header carrying the contact address
	SignatureHeader string `json:"signature_header"` // webhook HMAC signature header name
	MailerHeader    string `json:"mailer_header"`    // X-Mailer value on sent mail; empty (default) omits the header
	TrackPath       string `json:"track_path"`       // path segment for the open-tracking pixel
	ReportPath      string `json:"report_path"`      // path segment for the report endpoint
	TelemetryPath   string `json:"telemetry_path"`   // path segment for the activity beacon (analytics-looking)
	FormAction      string `json:"form_action"`      // natural action path for captured forms (empty ⇒ post to the current URL)
	SessionCookie   string `json:"session_cookie"`   // cookie name that carries the recipient when a natural form action is used
	TrackerImage    string `json:"tracker_image"`    // file the open-tracker serves; a real asset (e.g. a logo) reads less like a 1x1 pixel
}

// Authorization holds the engagement scope that gates outbound simulated
// phishing. When Enforce is true, mail is only sent to recipients whose domain
// is in AllowedDomains (an empty list means no domain restriction) and only
// between StartDate and EndDate (RFC3339; empty means unbounded on that side).
type Authorization struct {
	Enforce        bool     `json:"enforce"`
	AllowedDomains []string `json:"allowed_domains"`
	StartDate      string   `json:"start_date"`
	EndDate        string   `json:"end_date"`
}

// Audit configures the append-only audit trail. An empty Path disables it.
type Audit struct {
	Path string `json:"path"`
}

// LandingScope restricts which inbound client IP ranges see live phishing
// behavior. When Enabled with ranges, requests from other addresses get a benign
// response and record nothing.
type LandingScope struct {
	Enabled          bool     `json:"enabled"`
	AllowedCIDRs     []string `json:"allowed_cidrs"`
	AllowedCountries []string `json:"allowed_countries"`
	GeoIPDB          string   `json:"geoip_db"`
}

// BenignResponse configures the page shown to non-targets (scanners, out-of-scope
// visitors, invalid/replayed links, and every request while the kill switch is
// engaged). File is an editable HTML file; StatusCode and ContentType shape the
// response; a non-empty RedirectURL sends non-targets there instead.
type BenignResponse struct {
	File        string `json:"file"`
	StatusCode  int    `json:"status_code"`
	ContentType string `json:"content_type"`
	RedirectURL string `json:"redirect_url"`
}

// ReplayProtection enables one-time-link protection: after a single-stage
// landing page has been visited, later GETs are served a benign response.
type ReplayProtection struct {
	Enabled bool `json:"enabled"`
}

// ScannerFilter configures automated-scanner classification. When Enabled, the
// phishing server returns a benign response — and records no event — for
// requests whose User-Agent looks like a mail gateway, sandbox, or crawler.
type ScannerFilter struct {
	Enabled    bool     `json:"enabled"`
	BlockEmpty bool     `json:"block_empty_user_agent"`
	UserAgents []string `json:"user_agents"`
}

// Classification configures the multi-signal request classifier. When Enabled,
// the phishing server scores each request on how bot-like it looks (fusing
// User-Agent coherence, Accept/client-hint/Sec-Fetch headers, an optional
// proxy-supplied JA3 fingerprint, and a datacenter-ASN flag) and serves the
// benign response — recording no event — when the score meets Threshold. This is
// a stronger successor to the User-Agent-only ScannerFilter; the two can run
// together (the scanner filter feeds one signal into the score).
type Classification struct {
	Enabled       bool     `json:"enabled"`
	Threshold     int      `json:"threshold"`       // suspicion score (0-100) at/above which a request is treated as automated; 0 ⇒ default 60
	TrustProxyJA3 bool     `json:"trust_proxy_ja3"` // honor an X-JA3 header set by a trusted fronting proxy
	BadJA3        []string `json:"bad_ja3"`         // extra known-bad JA3 hashes on top of the built-ins
}

// PathTokens configures signed, path-based recipient tokens. When Key is set,
// phishing links carry an HMAC-signed token in the URL path instead of the
// legacy recipient query parameter. The key must be stable across restarts so
// previously sent links keep resolving; an empty Key keeps the legacy scheme.
type PathTokens struct {
	Key string `json:"key"`
	// Prefix is an optional leading path segment for phishing links, e.g.
	// "account" yields /account/<token>. It makes URLs read like a real site.
	Prefix string `json:"prefix"`
}

// Config represents the configuration information.
type Config struct {
	AdminConf       AdminServer      `json:"admin_server"`
	PhishConf       PhishServer      `json:"phish_server"`
	DBName          string           `json:"db_name"`
	DBPath          string           `json:"db_path"`
	DBSSLCaPath     string           `json:"db_sslca_path"`
	MigrationsPath  string           `json:"migrations_prefix"`
	TestFlag        bool             `json:"test_flag"`
	ContactAddress  string           `json:"contact_address"`
	FingerprintConf Fingerprint      `json:"fingerprint"`
	AuthConf        Authorization    `json:"authorization"`
	AuditConf       Audit            `json:"audit"`
	PathTokensConf  PathTokens       `json:"path_tokens"`
	ScannerConf     ScannerFilter    `json:"scanner_filter"`
	ClassifyConf    Classification   `json:"classification"`
	LandingScope    LandingScope     `json:"landing_scope"`
	ReplayConf      ReplayProtection `json:"replay_protection"`
	BenignConf      BenignResponse   `json:"benign_response"`
	Logging         *log.Config      `json:"logging"`
}

// AuthorizationWindow parses the configured start and end dates. Empty values
// yield zero times (an unbounded side). A malformed date returns an error so the
// caller can fail closed rather than silently ignore an intended restriction.
func (c *Config) AuthorizationWindow() (start, end time.Time, err error) {
	if c.AuthConf.StartDate != "" {
		start, err = time.Parse(time.RFC3339, c.AuthConf.StartDate)
		if err != nil {
			return start, end, fmt.Errorf("invalid authorization start_date %q: %v", c.AuthConf.StartDate, err)
		}
	}
	if c.AuthConf.EndDate != "" {
		end, err = time.Parse(time.RFC3339, c.AuthConf.EndDate)
		if err != nil {
			return start, end, fmt.Errorf("invalid authorization end_date %q: %v", c.AuthConf.EndDate, err)
		}
	}
	if !start.IsZero() && !end.IsZero() && end.Before(start) {
		return start, end, fmt.Errorf("authorization end_date %q is before start_date %q", c.AuthConf.EndDate, c.AuthConf.StartDate)
	}
	return start, end, nil
}

// Version contains the current gophish version
var Version = ""

// The following package-level variables hold the currently active fingerprint
// strings. They default to JellyPhish's built-in values and are overridden by
// the "fingerprint" section of the config file via applyFingerprint. They are
// read from several packages (controllers, models, webhook), so keeping them
// here — the config package only depends on the logger — avoids import cycles.
var (
	// ServerName is the server type returned in the transparency response and
	// used in the X-Mailer/X-Server headers.
	ServerName = "JellyPhish"
	// ServerHeader is the HTTP Server header returned by the phishing server.
	ServerHeader = "Apache-Jellyphish/1.1"
	// RobotsContent is the body served at /robots.txt on the phishing server.
	RobotsContent = "User-agent: *\nDisallow: /"
	// ContactHeader is the email header carrying the transparency contact address.
	ContactHeader = "X-Jellyphish-Contact"
	// SignatureHeader is the HTTP header carrying the webhook HMAC signature.
	SignatureHeader = "X-Jellyphish-Signature"
	// MailerHeader is the X-Mailer value written on sent mail. It is empty by
	// default so no X-Mailer header is emitted — the header (and especially a
	// value inconsistent with the pretext) is a fingerprint. Set it in the
	// fingerprint config to include a plausible mail-client string.
	MailerHeader = ""
	// TrackPath is the phishing-server path segment for the open-tracking pixel.
	TrackPath = "track"
	// ReportPath is the phishing-server path segment for the report endpoint.
	ReportPath = "report"
	// TelemetryPath is the phishing-server path segment the activity beacon posts
	// to. It is deliberately analytics-looking ("collect") and configurable so the
	// beacon reads like ordinary web analytics rather than a tool-specific probe.
	TelemetryPath = "collect"
	// FormAction, when set, is the action captured landing-page forms post to
	// (e.g. "/login"), instead of the current tokenized URL. The recipient is then
	// resolved from SessionCookie set on the landing view. Empty keeps the classic
	// behavior (post back to the current URL).
	FormAction = ""
	// SessionCookie is the cookie name that carries the recipient across a natural
	// form action. It is a common, innocuous session-cookie name by default.
	SessionCookie = "sid"
	// TrackerImage is the file served for the open-tracking request. Point it at a
	// real image (e.g. a logo used with {{.TrackingURL}} as a visible <img>) so the
	// open fetch looks intentional instead of a 1x1 pixel. Defaults to the pixel.
	TrackerImage = "static/images/pixel.png"
)

// Benign-response settings served to non-targets; overridden by the
// "benign_response" config block via applyBenign.
var (
	// BenignFile is the HTML file shown to non-targets.
	BenignFile = "templates/benign.html"
	// BenignStatus is the HTTP status of the benign response.
	BenignStatus = 404
	// BenignContentType is the Content-Type of the benign response.
	BenignContentType = "text/html; charset=utf-8"
	// BenignRedirectURL, when set, redirects non-targets instead of serving the file.
	BenignRedirectURL = ""
)

// applyBenign overrides the benign-response variables from config.
func applyBenign(b BenignResponse) {
	if b.File != "" {
		BenignFile = b.File
	}
	if b.StatusCode != 0 {
		BenignStatus = b.StatusCode
	}
	if b.ContentType != "" {
		BenignContentType = b.ContentType
	}
	BenignRedirectURL = b.RedirectURL
}

// applyFingerprint overrides the active fingerprint variables with any
// non-empty values provided in the config file.
func applyFingerprint(fp Fingerprint) {
	if fp.ServerName != "" {
		ServerName = fp.ServerName
	}
	if fp.ServerHeader != "" {
		ServerHeader = fp.ServerHeader
	}
	if fp.RobotsContent != "" {
		RobotsContent = fp.RobotsContent
	}
	if fp.ContactHeader != "" {
		ContactHeader = fp.ContactHeader
	}
	if fp.SignatureHeader != "" {
		SignatureHeader = fp.SignatureHeader
	}
	if fp.MailerHeader != "" {
		MailerHeader = fp.MailerHeader
	}
	if fp.TrackPath != "" {
		TrackPath = strings.Trim(fp.TrackPath, "/")
	}
	if fp.ReportPath != "" {
		ReportPath = strings.Trim(fp.ReportPath, "/")
	}
	if fp.TelemetryPath != "" {
		TelemetryPath = strings.Trim(fp.TelemetryPath, "/")
	}
	if fp.FormAction != "" {
		FormAction = fp.FormAction
	}
	if fp.SessionCookie != "" {
		SessionCookie = fp.SessionCookie
	}
	if fp.TrackerImage != "" {
		TrackerImage = fp.TrackerImage
	}
}

// LoadConfig loads the configuration from the specified filepath
func LoadConfig(filepath string) (*Config, error) {
	// Get the config file
	configFile, err := ioutil.ReadFile(filepath)
	if err != nil {
		return nil, err
	}
	config := &Config{}
	err = json.Unmarshal(configFile, config)
	if err != nil {
		return nil, err
	}
	if config.Logging == nil {
		config.Logging = &log.Config{}
	}
	// Choosing the migrations directory based on the database used.
	config.MigrationsPath = config.MigrationsPath + config.DBName
	// Explicitly set the TestFlag to false to prevent config.json overrides
	config.TestFlag = false
	// Apply any per-exercise fingerprint overrides from the config file.
	applyFingerprint(config.FingerprintConf)
	applyBenign(config.BenignConf)
	return config, nil
}

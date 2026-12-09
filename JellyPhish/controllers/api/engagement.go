package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gophish/gophish/audit"
	"github.com/gophish/gophish/authz"
	"github.com/gophish/gophish/botfilter"
	"github.com/gophish/gophish/config"
	"github.com/gophish/gophish/geoscope"
	"github.com/gophish/gophish/models"
	"github.com/gophish/gophish/netscope"
	"github.com/gophish/gophish/phishurl"
	"github.com/gophish/gophish/replayguard"
)

// Control is the status of a single safety or OPSEC control.
type Control struct {
	Name     string `json:"name"`
	Category string `json:"category"` // safety | opsec | evasion
	Active   bool   `json:"active"`
	Detail   string `json:"detail"`
	Help     string `json:"help"`   // one-line how-to (shown as a tooltip)
	Config   string `json:"config"` // config.json snippet to set it up
}

// Config snippets shown in each control's "how to set up" help.
const (
	cfgAuthorization = `"authorization": {
  "enforce": true,
  "allowed_domains": ["clientcorp.com"],
  "start_date": "2026-08-01T09:00:00Z",
  "end_date":   "2026-08-15T17:00:00Z"
}`
	cfgKillSwitch = `No config — use the Engage / Clear button above, or send a signal:
  kill -USR1 <pid>   # engage
  kill -USR2 <pid>   # clear`
	cfgAudit       = `"audit": { "path": "audit.log" }   // "" disables it`
	cfgPathTokens  = `"path_tokens": { "key": "a-stable-secret-16+chars", "prefix": "account" }`
	cfgFingerprint = `"fingerprint": {
  "server_header": "Microsoft-IIS/10.0",
  "track_path": "assets",
  "report_path": "feedback"
}`
	cfgBenign = `"benign_response": {
  "file": "templates/benign.html",          // editable HTML — edit freely
  "status_code": 404,                         // 200 = looks like a normal page
  "content_type": "text/html; charset=utf-8",
  "redirect_url": ""                          // set to bounce non-targets to a real site
}`
	cfgScanner  = `"scanner_filter": { "enabled": true, "block_empty_user_agent": true, "user_agents": [] }`
	cfgNetScope = `"landing_scope": { "enabled": true, "allowed_cidrs": ["198.51.100.0/24"] }`
	cfgGeoScope = `"landing_scope": { "enabled": true, "allowed_countries": ["US", "GB"] }`
	cfgReplay   = `"replay_protection": { "enabled": true }`
)

// EngagementStatus summarizes the deployment's active safety and evasion posture.
type EngagementStatus struct {
	KillSwitchEngaged bool      `json:"kill_switch_engaged"`
	GeneratedAt       time.Time `json:"generated_at"`
	Controls          []Control `json:"controls"`
}

// BuildEngagementStatus reads the process-wide feature state into a status
// snapshot. It is used by both the JSON API and the server-rendered page.
func BuildEngagementStatus() EngagementStatus {
	s := EngagementStatus{
		KillSwitchEngaged: authz.Default.Killed(),
		GeneratedAt:       time.Now().UTC(),
	}

	// Safety / accountability.
	authzDetail := "not enforced (no scope restriction on sending)"
	if authz.Default.Enforcing() {
		start, end := authz.Default.Window()
		authzDetail = fmt.Sprintf("%d allowed domain(s); window %s..%s",
			len(authz.Default.AllowedDomains()), fmtTime(start), fmtTime(end))
	}
	add := func(name, cat string, active bool, detail, help, config string) {
		s.Controls = append(s.Controls, Control{Name: name, Category: cat, Active: active, Detail: detail, Help: help, Config: config})
	}
	add("Authorization gate", "safety", authz.Default.Enforcing(), authzDetail,
		"Restrict sending to approved recipient domains and a time window (fails closed).", cfgAuthorization)
	add("Kill switch", "safety", authz.Default.Killed(),
		ternary(authz.Default.Killed(), "ENGAGED — sending halted, landing pages neutralized", "clear"),
		"Instantly halt all sending and neutralize landing pages. Toggle it with the button above.", cfgKillSwitch)
	add("Audit log", "safety", audit.Enabled(), ternary(audit.Enabled(), "recording", "disabled"),
		"Append-only, tamper-evident record. Set a path to enable.", cfgAudit)

	// OPSEC — URL & identity.
	tokenDetail := "disabled (legacy recipient query parameter)"
	if phishurl.Enabled() {
		if p := phishurl.Default.Prefix(); p != "" {
			tokenDetail = fmt.Sprintf("signed path tokens, prefix %q", p)
		} else {
			tokenDetail = "signed path tokens"
		}
	}
	add("Signed path-token URLs", "opsec", phishurl.Enabled(), tokenDetail,
		"Replace the ?show= parameter with a signed token in the path. Required for multi-stage.", cfgPathTokens)
	add("Server fingerprint", "opsec", true,
		fmt.Sprintf("Server=%q; pixel=/%s; report=/%s", config.ServerHeader, config.TrackPath, config.ReportPath),
		"Impersonate ordinary infrastructure (Server header, robots.txt, pixel/report paths).", cfgFingerprint)
	benignDetail := fmt.Sprintf("status %d, serves %q", config.BenignStatus, config.BenignFile)
	if config.BenignRedirectURL != "" {
		benignDetail = "redirects non-targets to " + config.BenignRedirectURL
	}
	add("Benign response", "opsec", true, benignDetail,
		"The page shown to non-targets (scanners, out-of-scope, invalid/replayed links, kill switch). Edit templates/benign.html; set status 200 to look like a normal page, or redirect_url to bounce to a real site.", cfgBenign)

	// Evasion — landing gating.
	add("Scanner filter", "evasion", botfilter.Default.Enabled(),
		ternary(botfilter.Default.Enabled(), "scanner User-Agents served benign", "disabled"),
		"Serve a benign page (and record nothing) to scanner User-Agents.", cfgScanner)
	add("Network scope", "evasion", netscope.Default.Enforcing(),
		ternary(netscope.Default.Enforcing(), "restricted to allowed CIDR ranges", "disabled"),
		"Only authorized inbound CIDR ranges see live behavior.", cfgNetScope)
	add("Country scope", "evasion", geoscope.Default.Enforcing(),
		ternary(geoscope.Default.Enforcing(), "restricted to allowed countries", "disabled"),
		"Only authorized countries see live behavior (via GeoIP).", cfgGeoScope)
	add("Replay protection", "evasion", replayguard.Default.Enabled(),
		ternary(replayguard.Default.Enabled(), "one-time links (single-stage pages)", "disabled"),
		"One-time links on single-stage pages; later visits get the benign page.", cfgReplay)

	return s
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "∞"
	}
	return t.Format(time.RFC3339)
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// Engagement returns the current engagement/OPSEC status as JSON.
func (as *Server) Engagement(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Method, "GET") {
		JSONResponse(w, models.Response{Success: false, Message: "Method not allowed"}, http.StatusMethodNotAllowed)
		return
	}
	JSONResponse(w, BuildEngagementStatus(), http.StatusOK)
}

// engagement audit helpers, shared with the server-rendered page kill switch.

// EngageKillSwitch halts the engagement and records it in the audit log.
func EngageKillSwitch(actor string) {
	authz.Default.Kill()
	_ = audit.Log(audit.Event{Actor: actor, Action: "killswitch.engage", Outcome: "sending halted (admin UI)"})
}

// ClearKillSwitch resumes the engagement and records it in the audit log.
func ClearKillSwitch(actor string) {
	authz.Default.Revive()
	_ = audit.Log(audit.Event{Actor: actor, Action: "killswitch.clear", Outcome: "sending resumed (admin UI)"})
}

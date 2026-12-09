package controllers

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html"
	"io/ioutil"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/NYTimes/gziphandler"
	"github.com/gophish/gophish/authz"
	"github.com/gophish/gophish/botfilter"
	"github.com/gophish/gophish/classify"
	"github.com/gophish/gophish/config"
	ctx "github.com/gophish/gophish/context"
	"github.com/gophish/gophish/controllers/api"
	"github.com/gophish/gophish/geoscope"
	"github.com/gophish/gophish/interstitial"
	log "github.com/gophish/gophish/logger"
	"github.com/gophish/gophish/models"
	"github.com/gophish/gophish/netscope"
	"github.com/gophish/gophish/phishurl"
	"github.com/gophish/gophish/replayguard"
	"github.com/gophish/gophish/scenario"
	"github.com/gophish/gophish/tlsprofile"
	"github.com/gophish/gophish/util"
	"github.com/gophish/gophish/webobf"
	"github.com/gorilla/handlers"
	"github.com/gorilla/mux"
	"github.com/jordan-wright/unindexed"
)

// ErrInvalidRequest is thrown when a request with an invalid structure is
// received
var ErrInvalidRequest = errors.New("Invalid request")

// ErrCampaignComplete is thrown when an event is received for a campaign that
// has already been marked as complete.
var ErrCampaignComplete = errors.New("Event received on completed campaign")

// TransparencyResponse is the JSON response provided when a third-party
// makes a request to the transparency handler.
type TransparencyResponse struct {
	Server         string    `json:"server"`
	ContactAddress string    `json:"contact_address"`
	SendDate       time.Time `json:"send_date"`
}

// TransparencySuffix (when appended to a valid result ID), will cause Gophish
// to return a transparency response.
const TransparencySuffix = "+"

// PhishingServerOption is a functional option that is used to configure the
// the phishing server
type PhishingServerOption func(*PhishingServer)

// PhishingServer is an HTTP server that implements the campaign event
// handlers, such as email open tracking, click tracking, and more.
type PhishingServer struct {
	server         *http.Server
	config         config.PhishServer
	contactAddress string
}

// NewPhishingServer returns a new instance of the phishing server with
// provided options applied.
func NewPhishingServer(config config.PhishServer, options ...PhishingServerOption) *PhishingServer {
	defaultServer := &http.Server{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 10 * time.Second,
		Addr:         config.ListenURL,
	}
	ps := &PhishingServer{
		server: defaultServer,
		config: config,
	}
	for _, opt := range options {
		opt(ps)
	}
	ps.registerRoutes()
	return ps
}

// WithContactAddress sets the contact address used by the transparency
// handlers
func WithContactAddress(addr string) PhishingServerOption {
	return func(ps *PhishingServer) {
		ps.contactAddress = addr
	}
}

// customNotFound serves the benign response shown to non-targets: automated
// scanners, out-of-scope visitors, invalid/replayed links, and every request
// while the kill switch is engaged. Its content, status code, content type, and
// an optional redirect are all configurable (the "benign_response" block), so
// the edge can blend in rather than return a tell-tale error.
func customNotFound(w http.ResponseWriter, r *http.Request) {
	if config.BenignRedirectURL != "" {
		http.Redirect(w, r, config.BenignRedirectURL, http.StatusFound)
		return
	}
	body, err := ioutil.ReadFile(config.BenignFile)
	if err != nil {
		log.Error(err)
		body = []byte("Not Found")
	}
	w.Header().Set("Server", config.ServerHeader)
	w.Header().Set("Content-Type", config.BenignContentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(config.BenignStatus)
	w.Write(body)
}

// Start launches the phishing server, listening on the configured address.
func (ps *PhishingServer) Start() {
	if ps.config.UseTLS {
		// Shape the TLS listener to the configured server profile so the edge
		// doesn't advertise Go's default TLS fingerprint.
		ps.server.TLSConfig = tlsprofile.Build(ps.config.TLSProfile)
		err := util.CheckAndCreateSSL(ps.config.CertPath, ps.config.KeyPath)
		if err != nil {
			log.Fatal(err)
		}
		log.Infof("Starting phishing server at https://%s", ps.config.ListenURL)
		log.Fatal(ps.server.ListenAndServeTLS(ps.config.CertPath, ps.config.KeyPath))
	}
	// If TLS isn't configured, just listen on HTTP
	log.Infof("Starting phishing server at http://%s", ps.config.ListenURL)
	log.Fatal(ps.server.ListenAndServe())
}

// Shutdown attempts to gracefully shutdown the server.
func (ps *PhishingServer) Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()
	return ps.server.Shutdown(ctx)
}

// CreatePhishingRouter creates the router that handles phishing connections.
func (ps *PhishingServer) registerRoutes() {
	router := mux.NewRouter()
	fileServer := http.FileServer(unindexed.Dir("./static/endpoint/"))
	router.PathPrefix("/static/").Handler(http.StripPrefix("/static/", fileServer))
	// The tracking-pixel and report path segments are configurable so they are
	// not a fixed fingerprint of the framework.
	router.HandleFunc("/"+config.TrackPath, ps.TrackHandler)
	router.HandleFunc("/robots.txt", ps.RobotsHandler)
	router.HandleFunc("/{path:.*}/"+config.TrackPath, ps.TrackHandler)
	router.HandleFunc("/{path:.*}/"+config.ReportPath, ps.ReportHandler)
	router.HandleFunc("/"+config.ReportPath, ps.ReportHandler)
	// The activity beacon posts here; the path is analytics-looking so it doesn't
	// read as a tool-specific probe (the old beacon PATCHed the page URL itself).
	router.HandleFunc("/{path:.*}/"+config.TelemetryPath, ps.ActivityHandler)
	router.HandleFunc("/"+config.TelemetryPath, ps.ActivityHandler)
	router.HandleFunc("/{path:.*}", ps.PhishHandler)

	// Setup GZIP compression
	gzipWrapper, _ := gziphandler.NewGzipLevelHandler(gzip.BestCompression)
	phishHandler := gzipWrapper(router)

	// Respect X-Forwarded-For and X-Real-IP headers in case we're behind a
	// reverse proxy.
	phishHandler = handlers.ProxyHeaders(phishHandler)

	// Setup logging
	phishHandler = handlers.CombinedLoggingHandler(log.Writer(), phishHandler)
	ps.server.Handler = phishHandler
}

// TrackHandler tracks emails as they are opened, updating the status for the given Result
func (ps *PhishingServer) TrackHandler(w http.ResponseWriter, r *http.Request) {
	// When the kill switch is engaged the exercise is frozen: serve a benign
	// response and record nothing.
	if authz.Default.Killed() {
		customNotFound(w, r)
		return
	}
	// Automated scanners get a benign response and record no open.
	if botfilter.Default.IsScanner(r.Header.Get("User-Agent")) {
		customNotFound(w, r)
		return
	}
	// Multi-signal classifier: requests scoring as automated get the benign page.
	if blockedByClassifier(w, r) {
		return
	}
	// Requests from outside the authorized network ranges or countries are out
	// of scope.
	if ip := clientIP(r); !netscope.Default.Allowed(ip) || !geoscope.Default.Allowed(ip) {
		customNotFound(w, r)
		return
	}
	r, err := setupContext(r)
	if err != nil {
		// Log the error if it wasn't something we can safely ignore
		if err != ErrInvalidRequest && err != ErrCampaignComplete {
			log.Error(err)
		}
		customNotFound(w, r)
		return
	}
	// Check for a preview
	if _, ok := ctx.Get(r, "result").(models.EmailRequest); ok {
		http.ServeFile(w, r, config.TrackerImage)
		return
	}
	rs := ctx.Get(r, "result").(models.Result)
	rid := ctx.Get(r, "rid").(string)
	d := ctx.Get(r, "details").(models.EventDetails)

	// Check for a transparency request
	if strings.HasSuffix(rid, TransparencySuffix) {
		ps.TransparencyHandler(w, r)
		return
	}

	err = rs.HandleEmailOpened(d)
	if err != nil {
		log.Error(err)
	}
	http.ServeFile(w, r, config.TrackerImage)
}

// ActivityHandler records a genuine user interaction reported by the on-page
// activity beacon. The beacon posts here (an analytics-looking path) instead of
// issuing a PATCH to the landing URL, so the request reads like ordinary web
// telemetry. Same scope/scanner/kill-switch gates as the landing page apply.
func (ps *PhishingServer) ActivityHandler(w http.ResponseWriter, r *http.Request) {
	if authz.Default.Killed() {
		customNotFound(w, r)
		return
	}
	if botfilter.Default.IsScanner(r.Header.Get("User-Agent")) {
		customNotFound(w, r)
		return
	}
	if ip := clientIP(r); !netscope.Default.Allowed(ip) || !geoscope.Default.Allowed(ip) {
		customNotFound(w, r)
		return
	}
	r, err := setupContext(r)
	if err != nil {
		if err != ErrInvalidRequest && err != ErrCampaignComplete {
			log.Error(err)
		}
		customNotFound(w, r)
		return
	}
	// A preview send has no persistent result to update.
	if _, ok := ctx.Get(r, "result").(models.EmailRequest); ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rs := ctx.Get(r, "result").(models.Result)
	d := ctx.Get(r, "details").(models.EventDetails)
	if err := rs.HandleActivityInformation(d); err != nil {
		log.Error(err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ReportHandler tracks emails as they are reported, updating the status for the given Result
func (ps *PhishingServer) ReportHandler(w http.ResponseWriter, r *http.Request) {
	r, err := setupContext(r)
	w.Header().Set("Access-Control-Allow-Origin", "*") // To allow Chrome extensions (or other pages) to report a campaign without violating CORS
	if err != nil {
		// Log the error if it wasn't something we can safely ignore
		if err != ErrInvalidRequest && err != ErrCampaignComplete {
			log.Error(err)
		}
		customNotFound(w, r)
		return
	}
	// Check for a preview
	if _, ok := ctx.Get(r, "result").(models.EmailRequest); ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	rs := ctx.Get(r, "result").(models.Result)
	rid := ctx.Get(r, "rid").(string)
	d := ctx.Get(r, "details").(models.EventDetails)

	// Check for a transparency request
	if strings.HasSuffix(rid, TransparencySuffix) {
		ps.TransparencyHandler(w, r)
		return
	}

	err = rs.HandleEmailReport(d)
	if err != nil {
		log.Error(err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// PhishHandler handles incoming client connections and registers the associated actions performed
// (such as clicked link, etc.)
func (ps *PhishingServer) PhishHandler(w http.ResponseWriter, r *http.Request) {
	// Emit the same identifying headers the benign response uses, so a valid-token
	// landing page and a benign (junk-path) response are indistinguishable by
	// their headers. No X-Server: advertising the software — and emitting it only
	// for valid recipients — is a fingerprint and a token-validity oracle.
	w.Header().Set("Server", config.ServerHeader)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// When the kill switch is engaged, neutralize the landing page: serve a
	// benign response and record no interaction.
	if authz.Default.Killed() {
		customNotFound(w, r)
		return
	}
	// Automated scanners get a benign response and record no click.
	if botfilter.Default.IsScanner(r.Header.Get("User-Agent")) {
		customNotFound(w, r)
		return
	}
	// Multi-signal classifier: requests scoring as automated get the benign page.
	if blockedByClassifier(w, r) {
		return
	}
	// Requests from outside the authorized network ranges or countries are out
	// of scope.
	if ip := clientIP(r); !netscope.Default.Allowed(ip) || !geoscope.Default.Allowed(ip) {
		customNotFound(w, r)
		return
	}
	r, err := setupContext(r)
	if err != nil {
		// Log the error if it wasn't something we can safely ignore
		if err != ErrInvalidRequest && err != ErrCampaignComplete {
			log.Error(err)
		}
		customNotFound(w, r)
		return
	}
	var ptx models.PhishingTemplateContext
	// Check for a preview
	if preview, ok := ctx.Get(r, "result").(models.EmailRequest); ok {
		ptx, err = models.NewPhishingTemplateContext(&preview, preview.BaseRecipient, preview.RId)
		if err != nil {
			log.Error(err)
			customNotFound(w, r)
			return
		}
		p, err := models.GetPage(preview.PageId, preview.UserId)
		if err != nil {
			log.Error(err)
			customNotFound(w, r)
			return
		}
		renderPhishResponse(w, r, ptx, p, renderOpts{})
		return
	}
	rs := ctx.Get(r, "result").(models.Result)
	rid := ctx.Get(r, "rid").(string)
	c := ctx.Get(r, "campaign").(models.Campaign)
	d := ctx.Get(r, "details").(models.EventDetails)
	opts := renderOpts{Obfuscate: c.ObfuscatePage, BrowserCheck: c.BrowserCheck}
	// When a natural form action is configured, remember the recipient in a
	// session cookie set on this landing view so a later POST to that natural
	// path (which carries no token) still resolves to this recipient.
	if config.FormAction != "" {
		stage, _ := ctx.Get(r, "stage").(int)
		setSessionCookie(w, rid, stage)
	}

	// Check for a transparency request
	if strings.HasSuffix(rid, TransparencySuffix) {
		ps.TransparencyHandler(w, r)
		return
	}

	p, err := models.GetPage(c.PageId, c.UserId)
	if err != nil {
		log.Error(err)
		customNotFound(w, r)
		return
	}
	// One-time-link protection: on a single-stage page, a GET after the page has
	// already been visited is a replay (a re-scan or a shared URL) and gets a
	// benign response. Multi-stage pages are exempt — their stages legitimately
	// revisit the landing endpoint.
	if replayguard.Default.Enabled() && r.Method == "GET" && !p.IsMultiStage() && hasLanded(rs.Status) {
		customNotFound(w, r)
		return
	}
	switch {
	case r.Method == "GET":
		err = rs.HandleClickedLink(d)
		if err != nil {
			log.Error(err)
		}
	case r.Method == "POST":
		err = rs.HandleFormSubmit(d)
		if err != nil {
			log.Error(err)
		}
	case r.Method == "PATCH":
		err = rs.HandleActivityInformation(d)
		if err != nil {
			log.Error(err)
		}
	}
	ptx, err = models.NewPhishingTemplateContext(&c, rs.BaseRecipient, rs.RId)
	if err != nil {
		log.Error(err)
		customNotFound(w, r)
	}
	// A multi-stage page walks the recipient through several URIs. This needs
	// the signed token to carry the stage, so it only engages when path tokens
	// are enabled; otherwise the page renders as a single classic landing page.
	if p.IsMultiStage() && phishurl.Enabled() {
		stage, _ := ctx.Get(r, "stage").(int)
		ps.renderStage(w, r, ptx, p, rs.RId, stage, opts)
		return
	}
	renderPhishResponse(w, r, ptx, p, opts)
}

// renderStage drives a multi-stage page: it serves the requested stage, or on a
// POST advances the recipient to the next stage (issuing a fresh signed token)
// or finishes to the redirect URL.
func (ps *PhishingServer) renderStage(w http.ResponseWriter, r *http.Request, ptx models.PhishingTemplateContext, p models.Page, rid string, stage int, opts renderOpts) {
	sc := p.Scenario()
	// Free navigation: expose a signed link to every stage so the page can render
	// a nav bar and the recipient can browse the "site" like a real web app. GET
	// to any stage's link serves that stage; POST still advances and records.
	if p.FreeNavigation {
		ptx.Stages = stageLinks(ptx.BaseURL, rid, sc, stage)
	}
	// NextForm consults the current stage's optional branching rules using the
	// submitted form; a stage with no rules advances linearly.
	outcome := sc.NextForm(stage, r.Method, r.FormValue)
	switch outcome.Kind {
	case scenario.Advance:
		next, _ := sc.StageAt(outcome.Index)
		token := phishurl.Default.Encode(phishurl.Token{RID: rid, Stage: outcome.Index})
		nextURL := strings.TrimRight(ptx.BaseURL, "/") + "/" + phishurl.Default.LinkPath(token)
		if next.Slug != "" {
			nextURL += "/" + next.Slug
		}
		http.Redirect(w, r, nextURL, http.StatusFound)
	case scenario.Finish:
		if outcome.RedirectURL != "" {
			redirectURL, err := models.ExecuteTemplate(outcome.RedirectURL, ptx)
			if err != nil {
				log.Error(err)
				customNotFound(w, r)
				return
			}
			http.Redirect(w, r, redirectURL, http.StatusFound)
			return
		}
		// No redirect configured; render the final stage.
		final, _ := sc.StageAt(sc.Last())
		renderHTML(w, r, ptx, final.HTML, opts)
	case scenario.ServeStage:
		st, ok := sc.StageAt(outcome.Index)
		if !ok {
			customNotFound(w, r)
			return
		}
		renderHTML(w, r, ptx, st.HTML, opts)
	case scenario.Reprompt:
		// A branching rule rejected the input: re-serve the current stage,
		// optionally with an error banner (the submission was still recorded).
		st, ok := sc.StageAt(outcome.Index)
		if !ok {
			customNotFound(w, r)
			return
		}
		htmlBody := st.HTML
		if outcome.Message != "" {
			htmlBody = "<div style=\"padding:10px;margin:0 0 12px;border:1px solid #d9534f;background:#f2dede;color:#a94442;\">" +
				html.EscapeString(outcome.Message) + "</div>" + htmlBody
		}
		renderHTML(w, r, ptx, htmlBody, opts)
	default: // NotFound
		customNotFound(w, r)
	}
}

// stageLinks builds a signed, recipient-specific link for every stage in a
// scenario so a free-navigation landing page can offer a real nav bar. Each link
// carries a token signed for that stage index, so a GET serves the stage without
// letting a recipient forge a stage they were not issued.
func stageLinks(baseURL, rid string, sc scenario.Scenario, current int) []models.StageLink {
	base := strings.TrimRight(baseURL, "/")
	links := make([]models.StageLink, 0, len(sc.Stages))
	for i, st := range sc.Stages {
		token := phishurl.Default.Encode(phishurl.Token{RID: rid, Stage: i})
		u := base + "/" + phishurl.Default.LinkPath(token)
		if st.Slug != "" {
			u += "/" + st.Slug
		}
		name := st.Name
		if name == "" {
			name = fmt.Sprintf("Stage %d", i+1)
		}
		links = append(links, models.StageLink{
			Index:   i,
			Name:    name,
			Slug:    st.Slug,
			URL:     u,
			Current: i == current,
		})
	}
	return links
}

// renderPhishResponse handles rendering the correct response to the phishing
// connection. This usually involves writing out the page HTML or redirecting
// the user to the correct URL.
func renderPhishResponse(w http.ResponseWriter, r *http.Request, ptx models.PhishingTemplateContext, p models.Page, opts renderOpts) {
	// If the request was a form submit and a redirect URL was specified, we
	// should send the user to that URL
	if r.Method == "POST" {
		if p.RedirectURL != "" {
			redirectURL, err := models.ExecuteTemplate(p.RedirectURL, ptx)
			if err != nil {
				log.Error(err)
				customNotFound(w, r)
				return
			}
			http.Redirect(w, r, redirectURL, http.StatusFound)
			return
		}
	}
	renderHTML(w, r, ptx, p.HTML, opts)
}

// renderOpts carries the per-campaign landing-delivery toggles through the
// render path. The zero value serves the page verbatim (preview / legacy).
type renderOpts struct {
	Obfuscate    bool // wrap the body so a static scanner sees only an opaque blob
	BrowserCheck bool // gate the body behind a "checking your browser" interstitial
}

// renderHTML writes the templated HTML to the response, applying the campaign's
// landing-delivery toggles. BrowserCheck takes precedence over Obfuscate (the
// interstitial already carries its payload obfuscated). Either transform failing
// serves the benign page rather than leaking the cleartext landing HTML.
func renderHTML(w http.ResponseWriter, r *http.Request, ptx models.PhishingTemplateContext, rawHTML string, opts renderOpts) {
	rendered, err := models.ExecuteTemplate(rawHTML, ptx)
	if err != nil {
		log.Error(err)
		customNotFound(w, r)
		return
	}
	switch {
	case opts.BrowserCheck:
		wrapped, werr := interstitial.Wrap(rendered)
		if werr != nil {
			log.Error(werr)
			customNotFound(w, r)
			return
		}
		rendered = wrapped
	case opts.Obfuscate:
		wrapped, oerr := webobf.Obfuscate(rendered)
		if oerr != nil {
			log.Error(oerr)
			customNotFound(w, r)
			return
		}
		rendered = wrapped
	}
	w.Write([]byte(rendered))
}

// RobotsHandler prevents search engines, etc. from indexing phishing materials
func (ps *PhishingServer) RobotsHandler(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintln(w, config.RobotsContent)
}

// TransparencyHandler returns a TransparencyResponse for the provided result
// and campaign.
func (ps *PhishingServer) TransparencyHandler(w http.ResponseWriter, r *http.Request) {
	rs := ctx.Get(r, "result").(models.Result)
	tr := &TransparencyResponse{
		Server:         config.ServerName,
		SendDate:       rs.SendDate,
		ContactAddress: ps.contactAddress,
	}
	api.JSONResponse(w, tr, http.StatusOK)
}

// setupContext handles some of the administrative work around receiving a new
// request, such as checking the result ID, the campaign, etc.
func setupContext(r *http.Request) (*http.Request, error) {
	err := r.ParseForm()
	if err != nil {
		log.Error(err)
		return r, err
	}
	// Prefer a signed token carried in the URL path. A forged or scanner-
	// fabricated token fails the signature check and is ignored, falling back
	// to the legacy recipient query parameter.
	rid := ""
	stage := 0
	if phishurl.Enabled() {
		if tok, ok := tokenFromPath(r.URL.Path); ok {
			rid = tok.RID
			stage = tok.Stage
		}
	}
	if rid == "" {
		rid = r.Form.Get(models.RecipientParameter)
	}
	// Fallback: a session cookie set on the landing view. This lets a captured
	// form use a natural action (e.g. /login) whose path carries no token — the
	// recipient is still resolved from the cookie set when they first landed. A
	// signed token in the cookie is verified; otherwise the value is treated as a
	// bare recipient id, exactly like the query parameter.
	if rid == "" {
		if ck, cErr := r.Cookie(config.SessionCookie); cErr == nil && ck.Value != "" {
			if phishurl.Enabled() {
				if tok, dErr := phishurl.Default.Decode(ck.Value); dErr == nil {
					rid = tok.RID
					stage = tok.Stage
				}
			}
			if rid == "" {
				rid = ck.Value
			}
		}
	}
	if rid == "" {
		return r, ErrInvalidRequest
	}
	// Since we want to support the common case of adding a "+" to indicate a
	// transparency request, we need to take care to handle the case where the
	// request ends with a space, since a "+" is technically reserved for use
	// as a URL encoding of a space.
	if strings.HasSuffix(rid, " ") {
		// We'll trim off the space
		rid = strings.TrimRight(rid, " ")
		// Then we'll add the transparency suffix
		rid = fmt.Sprintf("%s%s", rid, TransparencySuffix)
	}
	// Finally, if this is a transparency request, we'll need to verify that
	// a valid rid has been provided, so we'll look up the result with a
	// trimmed parameter.
	id := strings.TrimSuffix(rid, TransparencySuffix)
	// Check to see if this is a preview or a real result
	if strings.HasPrefix(id, models.PreviewPrefix) {
		rs, err := models.GetEmailRequestByResultId(id)
		if err != nil {
			return r, err
		}
		r = ctx.Set(r, "result", rs)
		return r, nil
	}
	rs, err := models.GetResult(id)
	if err != nil {
		return r, err
	}
	c, err := models.GetCampaign(rs.CampaignId, rs.UserId)
	if err != nil {
		log.Error(err)
		return r, err
	}
	// Don't process events for completed campaigns
	if c.Status == models.CampaignComplete {
		return r, ErrCampaignComplete
	}
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	// Handle post processing such as GeoIP
	err = rs.UpdateGeo(ip)
	if err != nil {
		log.Error(err)
	}
	d := models.EventDetails{
		Payload: r.Form,
		Browser: make(map[string]string),
		Stage:   stage,
	}
	d.Browser["address"] = ip
	d.Browser["user-agent"] = r.Header.Get("User-Agent")

	r = ctx.Set(r, "rid", rid)
	r = ctx.Set(r, "stage", stage)
	r = ctx.Set(r, "result", rs)
	r = ctx.Set(r, "campaign", c)
	r = ctx.Set(r, "details", d)
	return r, nil
}

// hasLanded reports whether a result has already registered a landing-page
// interaction (used by one-time-link replay protection).
func hasLanded(status string) bool {
	return status == models.EventClicked ||
		status == models.ActivityDetected ||
		status == models.EventDataSubmit
}

// clientIP returns the requesting client's IP address. The phishing server
// applies ProxyHeaders middleware, so r.RemoteAddr already reflects the real
// client when behind a trusted reverse proxy.
func clientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// blockedByClassifier serves the benign page and reports true when the
// multi-signal classifier scores the request as automated. It is a no-op (and
// returns false) when classification is disabled, so it is safe to call
// unconditionally on every gated landing/track/beacon handler.
func blockedByClassifier(w http.ResponseWriter, r *http.Request) bool {
	sus, score, reasons := classify.Default.Suspicious(r, clientIP(r))
	if sus {
		log.Infof("Request classifier: benign response (suspicion %d) reasons=%v", score, reasons)
		customNotFound(w, r)
	}
	return sus
}

// setSessionCookie stores the recipient in a session cookie so a captured form
// with a natural action (config.FormAction) still resolves the recipient on POST.
// When path tokens are enabled the cookie carries a signed token (rid + stage);
// otherwise it carries the bare recipient id, matching the query-parameter model.
func setSessionCookie(w http.ResponseWriter, rid string, stage int) {
	value := rid
	if phishurl.Enabled() {
		value = phishurl.Default.Encode(phishurl.Token{RID: rid, Stage: stage})
	}
	http.SetCookie(w, &http.Cookie{
		Name:     config.SessionCookie,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
	})
}

// tokenFromPath returns the first path segment that decodes to a valid signed
// token. Because tokens are signed, an ordinary path segment cannot masquerade
// as one, so this is safe to run across every segment (prefix, slug, and the
// /track or /report suffix included).
func tokenFromPath(p string) (phishurl.Token, bool) {
	for _, seg := range strings.Split(p, "/") {
		if seg == "" {
			continue
		}
		if tok, err := phishurl.Default.Decode(seg); err == nil {
			return tok, true
		}
	}
	return phishurl.Token{}, false
}

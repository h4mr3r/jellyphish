package main

/*
gophish - Open-Source Phishing Framework

The MIT License (MIT)

Copyright (c) 2013 Jordan Wright

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/
import (
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gopkg.in/alecthomas/kingpin.v2"

	"github.com/gophish/gophish/audit"
	"github.com/gophish/gophish/authz"
	"github.com/gophish/gophish/botfilter"
	"github.com/gophish/gophish/classify"
	"github.com/gophish/gophish/config"
	"github.com/gophish/gophish/controllers"
	"github.com/gophish/gophish/dialer"
	"github.com/gophish/gophish/geoscope"
	"github.com/gophish/gophish/imap"
	log "github.com/gophish/gophish/logger"
	"github.com/gophish/gophish/middleware"
	"github.com/gophish/gophish/models"
	"github.com/gophish/gophish/netscope"
	"github.com/gophish/gophish/phishurl"
	"github.com/gophish/gophish/replayguard"
	"github.com/gophish/gophish/webhook"
)

const (
	modeAll   string = "all"
	modeAdmin string = "admin"
	modePhish string = "phish"
)

var (
	configPath    = kingpin.Flag("config", "Location of config.json.").Default("./config.json").String()
	disableMailer = kingpin.Flag("disable-mailer", "Disable the mailer (for use with multi-system deployments)").Bool()
	mode          = kingpin.Flag("mode", fmt.Sprintf("Run the binary in one of the modes (%s, %s or %s)", modeAll, modeAdmin, modePhish)).
			Default("all").Enum(modeAll, modeAdmin, modePhish)
)

func main() {
	// Load the version

	version, err := ioutil.ReadFile("./VERSION")
	if err != nil {
		log.Fatal(err)
	}
	kingpin.Version(string(version))

	// Parse the CLI flags and load the config
	kingpin.CommandLine.HelpFlag.Short('h')
	kingpin.Parse()

	// Load the config
	conf, err := config.LoadConfig(*configPath)
	// Just warn if a contact address hasn't been configured
	if err != nil {
		log.Fatal(err)
	}
	if conf.ContactAddress == "" {
		log.Warnf("No contact address has been configured.")
		log.Warnf("Please consider adding a contact_address entry in your config.json")
	}
	config.Version = string(version)

	// Configure the engagement authorization gate. A malformed window is a
	// fatal misconfiguration so we never silently ignore an intended
	// restriction and send out of scope.
	authStart, authEnd, err := conf.AuthorizationWindow()
	if err != nil {
		log.Fatal(err)
	}
	authz.Default.Configure(conf.AuthConf.Enforce, conf.AuthConf.AllowedDomains, authStart, authEnd)
	if conf.AuthConf.Enforce {
		log.Infof("Authorization gate ENABLED (%d allowed domain(s), window %q..%q). Send SIGUSR1 to engage the kill switch, SIGUSR2 to clear it.",
			len(conf.AuthConf.AllowedDomains), conf.AuthConf.StartDate, conf.AuthConf.EndDate)
	} else {
		log.Warn("Authorization gate is DISABLED (authorization.enforce=false); sending is not scope-restricted. The kill switch (SIGUSR1) still works.")
	}

	// Open the append-only audit trail and record the engagement policy this
	// process started with.
	if err := audit.Open(conf.AuditConf.Path); err != nil {
		log.Fatalf("could not open audit log %q: %v", conf.AuditConf.Path, err)
	}
	if audit.Enabled() {
		auditLog(audit.Event{
			Actor:  "system",
			Action: "engagement.configured",
			Details: map[string]string{
				"enforce":         fmt.Sprintf("%t", conf.AuthConf.Enforce),
				"allowed_domains": fmt.Sprintf("%v", conf.AuthConf.AllowedDomains),
				"start_date":      conf.AuthConf.StartDate,
				"end_date":        conf.AuthConf.EndDate,
			},
		})
	}
	go handleKillSwitch()

	// Automatically neutralize the engagement when its authorized window ends.
	go handleAutoExpiry()

	// Enable signed, path-based recipient tokens when a key is configured.
	if conf.PathTokensConf.Key != "" {
		phishurl.Configure([]byte(conf.PathTokensConf.Key), conf.PathTokensConf.Prefix)
		log.Info("Path-token URLs ENABLED: phishing links carry a signed token in the path instead of the recipient query parameter.")
	}

	// Enable automated-scanner classification if configured.
	botfilter.Configure(conf.ScannerConf.Enabled, conf.ScannerConf.BlockEmpty, conf.ScannerConf.UserAgents)
	if conf.ScannerConf.Enabled {
		log.Info("Scanner filtering ENABLED: automated-scanner requests receive a benign response and record no event.")
	}

	// Multi-signal request classifier (a stronger successor to the UA-only
	// scanner filter). It reuses the botfilter UA classifier as one signal.
	classify.Configure(conf.ClassifyConf.Enabled, conf.ClassifyConf.Threshold, conf.ClassifyConf.TrustProxyJA3, conf.ClassifyConf.BadJA3)
	classify.Default.SetScannerUAClassifier(func(ua string) bool { return botfilter.Default.IsScanner(ua) })
	if conf.ClassifyConf.Enabled {
		log.Info("Request classification ENABLED: requests scoring above the configured threshold receive a benign response and record no event.")
	}

	// Restrict live landing behavior to authorized network ranges. A malformed
	// CIDR is a fatal misconfiguration so we never silently ignore the scope.
	if err := netscope.Configure(conf.LandingScope.Enabled, conf.LandingScope.AllowedCIDRs); err != nil {
		log.Fatal(err)
	}
	if netscope.Default.Enforcing() {
		log.Infof("Landing scope ENABLED: only %d authorized network range(s) see live phishing behavior.", len(conf.LandingScope.AllowedCIDRs))
	}

	// Country allowlisting uses the bundled GeoIP database by default.
	geoDB := conf.LandingScope.GeoIPDB
	if geoDB == "" {
		geoDB = "static/db/geolite2-city.mmdb"
	}
	if err := geoscope.Configure(conf.LandingScope.Enabled, conf.LandingScope.AllowedCountries, geoDB); err != nil {
		log.Fatal(err)
	}
	if geoscope.Default.Enforcing() {
		log.Infof("Country scope ENABLED: only %d authorized country/countries see live phishing behavior.", len(conf.LandingScope.AllowedCountries))
	}

	// One-time-link replay protection (single-stage pages).
	replayguard.Configure(conf.ReplayConf.Enabled)
	if conf.ReplayConf.Enabled {
		log.Info("Replay protection ENABLED: repeat visits to a single-stage landing page receive a benign response.")
	}

	// Configure our various upstream clients to make sure that we restrict
	// outbound connections as needed.
	dialer.SetAllowedHosts(conf.AdminConf.AllowedInternalHosts)
	webhook.SetTransport(&http.Transport{
		DialContext: dialer.Dialer().DialContext,
	})

	err = log.Setup(conf.Logging)
	if err != nil {
		log.Fatal(err)
	}

	// Provide the option to disable the built-in mailer
	// Setup the global variables and settings
	err = models.Setup(conf)
	if err != nil {
		log.Fatal(err)
	}

	// Unlock any maillogs that may have been locked for processing
	// when Gophish was last shutdown.
	err = models.UnlockAllMailLogs()
	if err != nil {
		log.Fatal(err)
	}

	// Create our servers
	adminOptions := []controllers.AdminServerOption{}
	if *disableMailer {
		adminOptions = append(adminOptions, controllers.WithWorker(nil))
	}
	adminConfig := conf.AdminConf
	adminServer := controllers.NewAdminServer(adminConfig, adminOptions...)
	middleware.Store.Options.Secure = adminConfig.UseTLS

	phishConfig := conf.PhishConf
	phishServer := controllers.NewPhishingServer(phishConfig)

	imapMonitor := imap.NewMonitor()
	if *mode == "admin" || *mode == "all" {
		go adminServer.Start()
		go imapMonitor.Start()
	}
	if *mode == "phish" || *mode == "all" {
		go phishServer.Start()
	}

	// Handle graceful shutdown
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	<-c
	log.Info("CTRL+C Received... Gracefully shutting down servers")
	if *mode == modeAdmin || *mode == modeAll {
		adminServer.Shutdown()
		imapMonitor.Shutdown()
	}
	if *mode == modePhish || *mode == modeAll {
		phishServer.Shutdown()
	}

}

// handleKillSwitch listens for operator signals to engage or clear the
// engagement kill switch without restarting the process. SIGUSR1 halts all
// sending and neutralizes live landing pages; SIGUSR2 clears it.
func handleKillSwitch() {
	killChan := make(chan os.Signal, 1)
	signal.Notify(killChan, syscall.SIGUSR1, syscall.SIGUSR2)
	for sig := range killChan {
		switch sig {
		case syscall.SIGUSR1:
			authz.Default.Kill()
			log.Error("KILL SWITCH ENGAGED: all sending halted and landing pages neutralized (SIGUSR2 to clear)")
			auditLog(audit.Event{Actor: "operator", Action: "killswitch.engage", Outcome: "sending halted"})
		case syscall.SIGUSR2:
			authz.Default.Revive()
			log.Warn("Kill switch cleared: sending and landing pages re-enabled")
			auditLog(audit.Event{Actor: "operator", Action: "killswitch.clear", Outcome: "sending resumed"})
		}
	}
}

// handleAutoExpiry engages the kill switch automatically at the end of the
// authorized engagement window, so landing pages neutralize and sending halts
// without operator action if the exercise runs past its authorization. It only
// runs when enforcement is on and an end time is configured; it fires once, then
// exits. An operator can still clear it afterward with SIGUSR2.
func handleAutoExpiry() {
	if !authz.Default.Enforcing() {
		return
	}
	_, end := authz.Default.Window()
	if end.IsZero() {
		return
	}
	for {
		if authz.Default.ExpireIfEnded(time.Now()) {
			log.Errorf("ENGAGEMENT EXPIRED at %s: kill switch engaged automatically; sending halted and landing pages neutralized (SIGUSR2 to override)", end.Format(time.RFC3339))
			auditLog(audit.Event{Actor: "system", Action: "engagement.expire", Outcome: "kill switch engaged at window end"})
			return
		}
		// Sleep until the end (capped) so the switch trips promptly without busy
		// waiting; the cap bounds drift if the system clock jumps.
		wait := time.Until(end)
		if wait <= 0 {
			wait = time.Second
		}
		if wait > time.Minute {
			wait = time.Minute
		}
		time.Sleep(wait)
	}
}

// auditLog appends an audit event, logging (but not failing on) any write error
// so that audit integrity problems are visible without disrupting operation.
func auditLog(e audit.Event) {
	if err := audit.Log(e); err != nil {
		log.Errorf("failed to write audit event %q: %v", e.Action, err)
	}
}

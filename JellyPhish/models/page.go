package models

import (
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/gophish/gophish/config"
	log "github.com/gophish/gophish/logger"
	"github.com/gophish/gophish/scenario"
)

// PageStageRule is an optional branching rule on a stage (see scenario.Rule).
// Rules are evaluated on submit; with none, the stage advances linearly.
type PageStageRule struct {
	Field   string `json:"field"`
	Op      string `json:"op"`
	Value   string `json:"value"`
	Action  string `json:"action"`
	Target  int    `json:"target"`
	Message string `json:"message"`
}

// PageStage is one additional step of a multi-stage landing scenario. Stage 0 is
// the Page's own HTML/settings; these are stages 1 and beyond, stored as JSON in
// the pages table.
type PageStage struct {
	Slug               string          `json:"slug"`
	HTML               string          `json:"html"`
	CaptureCredentials bool            `json:"capture_credentials"`
	CapturePasswords   bool            `json:"capture_passwords"`
	CheckUserActivity  bool            `json:"check_user_activity"`
	Rules              []PageStageRule `json:"rules,omitempty"`
}

// PageStages is an ordered list of extra stages, serialized to a JSON column.
type PageStages []PageStage

// Value implements driver.Valuer, storing the stages as a JSON string.
func (s PageStages) Value() (driver.Value, error) {
	if len(s) == 0 {
		return "", nil
	}
	b, err := json.Marshal(s)
	return string(b), err
}

// Scan implements sql.Scanner, parsing the JSON string back into stages.
func (s *PageStages) Scan(value interface{}) error {
	if value == nil {
		*s = nil
		return nil
	}
	var data []byte
	switch v := value.(type) {
	case []byte:
		data = v
	case string:
		data = []byte(v)
	default:
		return fmt.Errorf("unsupported type for PageStages: %T", value)
	}
	if len(data) == 0 {
		*s = nil
		return nil
	}
	return json.Unmarshal(data, s)
}

// Page contains the fields used for a Page model
type Page struct {
	Id                 int64      `json:"id" gorm:"column:id; primary_key:yes"`
	UserId             int64      `json:"-" gorm:"column:user_id"`
	Name               string     `json:"name"`
	HTML               string     `json:"html" gorm:"column:html"`
	CaptureCredentials bool       `json:"capture_credentials" gorm:"column:capture_credentials"`
	CapturePasswords   bool       `json:"capture_passwords" gorm:"column:capture_passwords"`
	CheckUserActivity  bool       `json:"check_user_activity" gorm:"column:check_user_activity"`
	Stages             PageStages `json:"stages" gorm:"column:stages"`
	// FreeNavigation, on a multi-stage page, exposes signed links to every stage
	// via the {{.Stages}} template variable so the landing page can offer a real
	// nav bar and the recipient can walk the "site" freely (GET any stage) rather
	// than being forced strictly forward. POST still advances/records as usual.
	FreeNavigation bool      `json:"free_navigation" gorm:"column:free_navigation"`
	RedirectURL    string    `json:"redirect_url" gorm:"column:redirect_url"`
	ModifiedDate   time.Time `json:"modified_date"`
}

// IsMultiStage reports whether the page has stages beyond the base page.
func (p *Page) IsMultiStage() bool {
	return len(p.Stages) > 0
}

// Scenario builds the multi-stage flow for this page: stage 0 is the page's own
// HTML and redirect, followed by any additional stages, so the phishing server
// can drive it with the scenario state machine.
func (p *Page) Scenario() scenario.Scenario {
	stages := []scenario.Stage{{
		Name:               p.Name,
		HTML:               p.HTML,
		CaptureCredentials: p.CaptureCredentials,
		CapturePasswords:   p.CapturePasswords,
		CheckUserActivity:  p.CheckUserActivity,
	}}
	for _, st := range p.Stages {
		rules := make([]scenario.Rule, 0, len(st.Rules))
		for _, r := range st.Rules {
			rules = append(rules, scenario.Rule{
				Field:   r.Field,
				Op:      r.Op,
				Value:   r.Value,
				Action:  r.Action,
				Target:  r.Target,
				Message: r.Message,
			})
		}
		stages = append(stages, scenario.Stage{
			Name:               st.Slug,
			Slug:               st.Slug,
			HTML:               st.HTML,
			CaptureCredentials: st.CaptureCredentials,
			CapturePasswords:   st.CapturePasswords,
			CheckUserActivity:  st.CheckUserActivity,
			Rules:              rules,
		})
	}
	return scenario.Scenario{Stages: stages, RedirectURL: p.RedirectURL}
}

// ErrPageNameNotSpecified is thrown if the name of the landing page is blank.
var ErrPageNameNotSpecified = errors.New("Page Name not specified")

// activityBeaconStart and activityBeaconEnd delimit the auto-injected activity
// beacon so it can be reliably located and removed regardless of how the
// surrounding page HTML is reformatted.
const (
	activityBeaconStart = "<!-- jp-activity-beacon:start -->"
	activityBeaconEnd   = "<!-- jp-activity-beacon:end -->"
)

// checkUserActivityScript is injected into a landing page when CheckUserActivity
// is enabled. Unlike a blind timer, it only reports activity after a genuine,
// user-generated interaction. Events synthesized by automated URL scanners and
// sandboxes have isTrusted === false and are ignored, so an "Activity Detected"
// event reflects a real human on the page rather than an automated fetch. It
// reports at most once and then detaches its listeners.
func checkUserActivityScript() string {
	return activityBeaconStart + `
<script>
(function () {
  var events = ['mousemove', 'mousedown', 'keydown', 'scroll', 'touchstart', 'pointerdown', 'wheel'];
  var fired = false;
  function detach() {
    for (var i = 0; i < events.length; i++) {
      window.removeEventListener(events[i], onInteraction, true);
    }
  }
  function report() {
    if (fired) { return; }
    fired = true;
    detach();
    var body = new URLSearchParams({
      userAgent: navigator.userAgent,
      screenResolution: (window.screen.width + 'x' + window.screen.height),
      language: navigator.language || navigator.userLanguage || ''
    });
    var url = window.location.origin + window.location.pathname.replace(/\/+$/, '') + '/` + config.TelemetryPath + `';
    try {
      if (navigator.sendBeacon) { navigator.sendBeacon(url, body); }
      else { fetch(url, { method: 'POST', body: body, keepalive: true }).catch(function () {}); }
    } catch (e) {}
  }
  function onInteraction(e) {
    if (e && e.isTrusted) { report(); }
  }
  for (var i = 0; i < events.length; i++) {
    window.addEventListener(events[i], onInteraction, true);
  }
})();
</script>
` + activityBeaconEnd + "\n"
}

// activityBeaconRe matches an auto-injected beacon block (including any trailing
// newline) so it can be stripped when the option is disabled.
var activityBeaconRe = regexp.MustCompile("(?s)" + regexp.QuoteMeta(activityBeaconStart) + ".*?" + regexp.QuoteMeta(activityBeaconEnd) + "\n?")

// legacyCheckUserActivityScript is the original timer-based beacon. It is kept
// only so that pages saved by earlier versions can be cleaned up or upgraded.
var legacyCheckUserActivityScript = "\n<script>\n<!-- PLEASE DO NOT TOUCH THIS SCRIPT, IT'S HERE BECAUSE THE OPTION IS SELECTED -->\nfunction getClientDetailsAsParameters() {\n    const details = {\n        userAgent: navigator.userAgent,\n        screenResolution: `${window.screen.width}x${window.screen.height}`,\n        language: navigator.language || navigator.userLanguage,\n    };\n\n    return new URLSearchParams(details).toString();\n}\n\nfunction sendPatchRequest() {\n    const clientDetails = getClientDetailsAsParameters();\n    let url = window.location.href;\n\n    url += window.location.search ? '&' : '?';\n    url += clientDetails;\n\n    fetch(url, {\n        method: 'PATCH',\n        headers: {\n            'Content-Type': 'application/json'\n        }\n    })\n\n    .catch(error => {\n        console.error('Error sending PATCH request:', error);\n    });\n}\n\nsetInterval(sendPatchRequest, 5000);\n</script>\n"

// processCaptureHTML rewrites landing-page HTML on save so that form submissions
// are sent to our server and credential/password capture behaves as configured.
// It is a pure function so it can be applied to every stage of a multi-stage
// page, not just the base HTML.
func processCaptureHTML(html string, captureCredentials, capturePasswords bool) (string, error) {
	d, err := goquery.NewDocumentFromReader(strings.NewReader(html))
	if err != nil {
		return html, err
	}
	forms := d.Find("form")
	forms.Each(func(i int, f *goquery.Selection) {
		// Point the form at our server. By default that's the current URL (empty
		// action); when a natural action is configured (config.FormAction, e.g.
		// "/login") the form posts there instead and the recipient is resolved
		// from the session cookie set on the landing view — so the form target
		// doesn't reveal a token URL.
		f.SetAttr("action", config.FormAction)
		if captureCredentials {
			if !capturePasswords {
				// Drop the name from password fields so they aren't captured.
				f.Find("input").Each(func(j int, input *goquery.Selection) {
					if t, _ := input.Attr("type"); strings.EqualFold(t, "password") {
						input.RemoveAttr("name")
					}
				})
			} else {
				// Re-add the name so the password is captured.
				f.Find("input").Each(func(j int, input *goquery.Selection) {
					if t, _ := input.Attr("type"); strings.EqualFold(t, "password") {
						input.SetAttr("name", "password")
					}
				})
			}
		} else {
			// Otherwise remove the name from all inputs.
			f.Find("input").Each(func(j int, input *goquery.Selection) {
				input.RemoveAttr("name")
			})
		}
	})
	return d.Html()
}

// hasUserSuppliedBeacon reports whether the HTML already contains an
// activity-reporting script the operator added by hand. In that case we must
// not auto-inject our own, matching the "bring your own script" option.
func hasUserSuppliedBeacon(html string) bool {
	return strings.Contains(html, "getClientDetailsAsParameters()") ||
		strings.Contains(html, "sendPatchRequest()")
}

// removeBeacon strips any auto-injected beacon, including the legacy timer-based
// script saved by earlier versions.
func removeBeacon(html string) string {
	html = activityBeaconRe.ReplaceAllString(html, "")
	return strings.Replace(html, legacyCheckUserActivityScript, "", 1)
}

// injectBeacon ensures exactly one auto-injected beacon is present, stripping
// any previous one first so repeated saves don't stack duplicates.
func injectBeacon(html string) string {
	html = removeBeacon(html)
	if hasUserSuppliedBeacon(html) {
		return html
	}
	if strings.Contains(html, "</body>") {
		return strings.Replace(html, "</body>", checkUserActivityScript()+"</body>", 1)
	}
	// No closing body tag to anchor to; append so the beacon still loads.
	return html + checkUserActivityScript()
}

// processStageHTML applies the beacon and capture transforms to one stage's HTML.
func processStageHTML(html string, captureCredentials, capturePasswords, checkUserActivity bool) (string, error) {
	if checkUserActivity {
		html = injectBeacon(html)
	} else {
		html = removeBeacon(html)
	}
	return processCaptureHTML(html, captureCredentials, capturePasswords)
}

// Validate ensures that a page contains the appropriate details and processes
// the base HTML plus every additional stage.
func (p *Page) Validate() error {
	if p.Name == "" {
		return ErrPageNameNotSpecified
	}
	// If the user specifies to capture passwords, we automatically capture
	// credentials.
	if p.CapturePasswords && !p.CaptureCredentials {
		p.CaptureCredentials = true
	}
	if err := ValidateTemplate(p.HTML); err != nil {
		return err
	}
	if err := ValidateTemplate(p.RedirectURL); err != nil {
		return err
	}

	var err error
	p.HTML, err = processStageHTML(p.HTML, p.CaptureCredentials, p.CapturePasswords, p.CheckUserActivity)
	if err != nil {
		return err
	}

	// Process each additional stage the same way as the base page.
	for i := range p.Stages {
		st := &p.Stages[i]
		if st.CapturePasswords && !st.CaptureCredentials {
			st.CaptureCredentials = true
		}
		if err := ValidateTemplate(st.HTML); err != nil {
			return err
		}
		st.HTML, err = processStageHTML(st.HTML, st.CaptureCredentials, st.CapturePasswords, st.CheckUserActivity)
		if err != nil {
			return err
		}
	}
	return nil
}

// GetPages returns the pages owned by the given user.
func GetPages(uid int64) ([]Page, error) {
	ps := []Page{}
	err := db.Where("user_id=?", uid).Find(&ps).Error
	if err != nil {
		log.Error(err)
		return ps, err
	}
	return ps, err
}

// GetPage returns the page, if it exists, specified by the given id and user_id.
func GetPage(id int64, uid int64) (Page, error) {
	p := Page{}
	err := db.Where("user_id=? and id=?", uid, id).Find(&p).Error
	if err != nil {
		log.Error(err)
	}
	return p, err
}

// GetPageByName returns the page, if it exists, specified by the given name and user_id.
func GetPageByName(n string, uid int64) (Page, error) {
	p := Page{}
	err := db.Where("user_id=? and name=?", uid, n).Find(&p).Error
	if err != nil {
		log.Error(err)
	}
	return p, err
}

// PostPage creates a new page in the database.
func PostPage(p *Page) error {
	err := p.Validate()
	if err != nil {
		log.Error(err)
		return err
	}
	// Insert into the DB
	err = db.Save(p).Error
	if err != nil {
		log.Error(err)
	}
	return err
}

// PutPage edits an existing Page in the database.
// Per the PUT Method RFC, it presumes all data for a page is provided.
func PutPage(p *Page) error {
	err := p.Validate()
	if err != nil {
		return err
	}
	err = db.Where("id=?", p.Id).Save(p).Error
	if err != nil {
		log.Error(err)
	}
	return err
}

// DeletePage deletes an existing page in the database.
// An error is returned if a page with the given user id and page id is not found.
func DeletePage(id int64, uid int64) error {
	err := db.Where("user_id=?", uid).Delete(Page{Id: id}).Error
	if err != nil {
		log.Error(err)
	}
	return err
}

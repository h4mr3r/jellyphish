package models

import (
	"strings"

	"github.com/PuerkitoBio/goquery"
	"gopkg.in/check.v1"
)

func (s *ModelsSuite) TestPostPage(c *check.C) {
	html := `<html>
			<head></head>
			<body><form action="example.com">
				<input name="username"/>
				<input name="password" type="password"/>
			</form></body>
		  </html>`
	p := Page{
		Name:        "Test Page",
		HTML:        html,
		RedirectURL: "http://example.com",
	}
	// Check the capturing credentials and passwords
	p.CaptureCredentials = true
	p.CapturePasswords = true
	err := PostPage(&p)
	c.Assert(err, check.Equals, nil)
	c.Assert(p.RedirectURL, check.Equals, "http://example.com")
	d, err := goquery.NewDocumentFromReader(strings.NewReader(p.HTML))
	c.Assert(err, check.Equals, nil)
	forms := d.Find("form")
	forms.Each(func(i int, f *goquery.Selection) {
		// Check the action has been set
		a, _ := f.Attr("action")
		c.Assert(a, check.Equals, "")
		// Check the password still has a name
		_, ok := f.Find("input[type=\"password\"]").Attr("name")
		c.Assert(ok, check.Equals, true)
		// Check the username is still correct
		u, ok := f.Find("input").Attr("name")
		c.Assert(ok, check.Equals, true)
		c.Assert(u, check.Equals, "username")
	})

	// Check what happens when we don't capture passwords
	p.CapturePasswords = false
	p.HTML = html
	p.RedirectURL = ""
	err = PutPage(&p)
	c.Assert(err, check.Equals, nil)
	c.Assert(p.RedirectURL, check.Equals, "")
	d, err = goquery.NewDocumentFromReader(strings.NewReader(p.HTML))
	c.Assert(err, check.Equals, nil)
	forms = d.Find("form")
	forms.Each(func(i int, f *goquery.Selection) {
		// Check the action has been set
		a, _ := f.Attr("action")
		c.Assert(a, check.Equals, "")
		// Check the password name has been removed
		_, ok := f.Find("input[type=\"password\"]").Attr("name")
		c.Assert(ok, check.Equals, false)
		// Check the username is still correct
		u, ok := f.Find("input").Attr("name")
		c.Assert(ok, check.Equals, true)
		c.Assert(u, check.Equals, "username")
	})

	// Check when we don't capture credentials
	p.CaptureCredentials = false
	p.HTML = html
	err = PutPage(&p)
	c.Assert(err, check.Equals, nil)
	d, err = goquery.NewDocumentFromReader(strings.NewReader(p.HTML))
	c.Assert(err, check.Equals, nil)
	forms = d.Find("form")
	forms.Each(func(i int, f *goquery.Selection) {
		// Check the action has been set
		a, _ := f.Attr("action")
		c.Assert(a, check.Equals, "")
		// Check the password name has been removed
		_, ok := f.Find("input[type=\"password\"]").Attr("name")
		c.Assert(ok, check.Equals, false)
		// Check the username name has been removed
		_, ok = f.Find("input").Attr("name")
		c.Assert(ok, check.Equals, false)
	})

	// Finally, re-enable capturing passwords (ref: #1267)
	p.CaptureCredentials = true
	p.CapturePasswords = true
	err = PutPage(&p)
	c.Assert(err, check.Equals, nil)
	d, err = goquery.NewDocumentFromReader(strings.NewReader(p.HTML))
	c.Assert(err, check.Equals, nil)
	forms = d.Find("form")
	forms.Each(func(i int, f *goquery.Selection) {
		// Check the password still has a name
		_, ok := f.Find("input[type=\"password\"]").Attr("name")
		c.Assert(ok, check.Equals, true)
	})
}

func (s *ModelsSuite) TestPageValidation(c *check.C) {
	html := `<html>
			<head></head>
			<body>{{.BaseURL}}</body>
		  </html>`
	p := Page{
		HTML:        html,
		RedirectURL: "http://example.com",
	}
	// Validate that a name is required
	err := p.Validate()
	c.Assert(err, check.Equals, ErrPageNameNotSpecified)

	p.Name = "Test Page"

	// Validate that CaptureCredentials is automatically set if somehow the
	// user fails to set it, but does indicate that passwords should be
	// captured
	p.CapturePasswords = true
	c.Assert(p.CaptureCredentials, check.Equals, false)
	err = p.Validate()
	c.Assert(err, check.Equals, nil)
	c.Assert(p.CaptureCredentials, check.Equals, true)

	// Validate that if the HTML contains an invalid template tag, that we
	// catch it
	p.HTML = `<html>
		<head></head>
		<body>{{.INVALIDTAG}}</body>
	  </html>`
	err = p.Validate()
	c.Assert(err, check.NotNil)

	// Validate that if the RedirectURL contains an invalid template tag, that
	// we catch it
	p.HTML = "valid data"
	p.RedirectURL = "http://example.com/{{.INVALIDTAG}}"
	err = p.Validate()
	c.Assert(err, check.NotNil)
}

func (s *ModelsSuite) TestPageStagesJSONRoundTrip(c *check.C) {
	stages := PageStages{
		{Slug: "verify", HTML: "<p>a</p>"},
		{Slug: "secure", HTML: "<p>b</p>", CaptureCredentials: true},
	}
	v, err := stages.Value()
	c.Assert(err, check.Equals, nil)

	var back PageStages
	c.Assert(back.Scan(v), check.Equals, nil)
	c.Assert(len(back), check.Equals, 2)
	c.Assert(back[0].Slug, check.Equals, "verify")
	c.Assert(back[1].CaptureCredentials, check.Equals, true)

	// Empty stages serialize to empty and scan back to nothing.
	empty, err := PageStages{}.Value()
	c.Assert(err, check.Equals, nil)
	var none PageStages
	c.Assert(none.Scan(empty), check.Equals, nil)
	c.Assert(len(none), check.Equals, 0)
}

func (s *ModelsSuite) TestMultiStagePagePersistenceAndScenario(c *check.C) {
	p := Page{
		Name:        "Multi Stage",
		HTML:        "<html><body><form><input name=\"u\"/></form></body></html>",
		RedirectURL: "http://example.com/done",
		Stages: PageStages{
			{Slug: "verify", HTML: "<html><body><form><input name=\"code\"/></form></body></html>", CaptureCredentials: true},
			{Slug: "secure", HTML: "<html><body><p>done</p></body></html>", CheckUserActivity: true},
		},
	}
	c.Assert(PostPage(&p), check.Equals, nil)

	// The JSON stages column round-trips through the database.
	got, err := GetPage(p.Id, p.UserId)
	c.Assert(err, check.Equals, nil)
	c.Assert(got.IsMultiStage(), check.Equals, true)
	c.Assert(len(got.Stages), check.Equals, 2)
	c.Assert(got.Stages[0].Slug, check.Equals, "verify")
	// Each stage's HTML was processed: form action rewritten, beacon injected
	// where requested.
	c.Assert(strings.Contains(got.Stages[0].HTML, "action=\"\""), check.Equals, true)
	c.Assert(strings.Contains(got.Stages[1].HTML, activityBeaconStart), check.Equals, true)

	// Scenario is the base stage plus the two extras.
	sc := got.Scenario()
	c.Assert(len(sc.Stages), check.Equals, 3)
	c.Assert(sc.RedirectURL, check.Equals, "http://example.com/done")
	c.Assert(sc.Stages[2].Slug, check.Equals, "secure")
}

func (s *ModelsSuite) TestActivityBeaconInjection(c *check.C) {
	p := Page{
		Name:              "Beacon Page",
		HTML:              "<html><head></head><body><p>hi</p></body></html>",
		CheckUserActivity: true,
	}
	err := p.Validate()
	c.Assert(err, check.Equals, nil)
	// The interaction-gated beacon is injected, keyed on genuine user input.
	c.Assert(strings.Contains(p.HTML, activityBeaconStart), check.Equals, true)
	c.Assert(strings.Contains(p.HTML, activityBeaconEnd), check.Equals, true)
	c.Assert(strings.Contains(p.HTML, "isTrusted"), check.Equals, true)
	c.Assert(strings.Contains(p.HTML, "navigator.sendBeacon"), check.Equals, true)
	// The old blind timer must not be present.
	c.Assert(strings.Contains(p.HTML, "setInterval"), check.Equals, false)

	// Re-validating must not stack a second beacon.
	err = p.Validate()
	c.Assert(err, check.Equals, nil)
	c.Assert(strings.Count(p.HTML, activityBeaconStart), check.Equals, 1)
}

func (s *ModelsSuite) TestActivityBeaconRemoval(c *check.C) {
	p := Page{
		Name:              "Beacon Page",
		HTML:              "<html><head></head><body><p>hi</p></body></html>",
		CheckUserActivity: true,
	}
	c.Assert(p.Validate(), check.Equals, nil)
	c.Assert(strings.Contains(p.HTML, activityBeaconStart), check.Equals, true)

	// Disabling the option strips the beacon entirely.
	p.CheckUserActivity = false
	c.Assert(p.Validate(), check.Equals, nil)
	c.Assert(strings.Contains(p.HTML, activityBeaconStart), check.Equals, false)
	c.Assert(strings.Contains(p.HTML, activityBeaconEnd), check.Equals, false)
	c.Assert(strings.Contains(p.HTML, "navigator.sendBeacon"), check.Equals, false)
}

func (s *ModelsSuite) TestActivityBeaconWithoutBodyTag(c *check.C) {
	// A landing page with no closing body tag should still receive the beacon.
	p := Page{
		Name:              "No Body Page",
		HTML:              "<div>hello</div>",
		CheckUserActivity: true,
	}
	c.Assert(p.Validate(), check.Equals, nil)
	c.Assert(strings.Contains(p.HTML, activityBeaconStart), check.Equals, true)
	c.Assert(strings.Contains(p.HTML, "navigator.sendBeacon"), check.Equals, true)
}

func (s *ModelsSuite) TestActivityBeaconLegacyUpgrade(c *check.C) {
	// A page saved by an earlier version stores the legacy timer script.
	p := Page{
		Name:              "Legacy Page",
		HTML:              "<html><head></head><body>" + legacyCheckUserActivityScript + "</body></html>",
		CheckUserActivity: true,
	}
	c.Assert(p.Validate(), check.Equals, nil)
	// The legacy timer is replaced by the interaction-gated beacon.
	c.Assert(strings.Contains(p.HTML, "setInterval"), check.Equals, false)
	c.Assert(strings.Contains(p.HTML, activityBeaconStart), check.Equals, true)
}

func (s *ModelsSuite) TestActivityBeaconUserSupplied(c *check.C) {
	// If the operator supplied their own activity script, we must not
	// auto-inject a second one.
	p := Page{
		Name:              "Custom Beacon Page",
		HTML:              "<html><head></head><body><script>function sendPatchRequest(){}</script></body></html>",
		CheckUserActivity: true,
	}
	c.Assert(p.Validate(), check.Equals, nil)
	c.Assert(strings.Contains(p.HTML, activityBeaconStart), check.Equals, false)
}

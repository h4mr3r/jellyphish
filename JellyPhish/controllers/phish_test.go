package controllers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/gophish/gophish/botfilter"
	"github.com/gophish/gophish/classify"
	"github.com/gophish/gophish/config"
	"github.com/gophish/gophish/geoscope"
	"github.com/gophish/gophish/models"
	"github.com/gophish/gophish/netscope"
	"github.com/gophish/gophish/phishurl"
	"github.com/gophish/gophish/replayguard"
)

func getFirstCampaign(t *testing.T) models.Campaign {
	campaigns, err := models.GetCampaigns(1)
	if err != nil {
		t.Fatalf("error getting first campaign from database: %v", err)
	}
	return campaigns[0]
}

func getFirstEmailRequest(t *testing.T) models.EmailRequest {
	campaign := getFirstCampaign(t)
	req := models.EmailRequest{
		TemplateId:    campaign.TemplateId,
		Template:      campaign.Template,
		PageId:        campaign.PageId,
		Page:          campaign.Page,
		URL:           "http://localhost.localdomain",
		UserId:        1,
		BaseRecipient: campaign.Results[0].BaseRecipient,
		SMTP:          campaign.SMTP,
		FromAddress:   campaign.SMTP.FromAddress,
	}
	err := models.PostEmailRequest(&req)
	if err != nil {
		t.Fatalf("error creating email request: %v", err)
	}
	return req
}

func openEmail(t *testing.T, ctx *testContext, rid string) {
	resp, err := http.Get(fmt.Sprintf("%s/track?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting /track endpoint: %v", err)
	}
	defer resp.Body.Close()
	got, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("error reading response body from /track endpoint: %v", err)
	}
	expected, err := ioutil.ReadFile("static/images/pixel.png")
	if err != nil {
		t.Fatalf("error reading local transparent pixel: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("unexpected tracking pixel data received. expected %#v got %#v", expected, got)
	}
}

func openEmail404(t *testing.T, ctx *testContext, rid string) {
	resp, err := http.Get(fmt.Sprintf("%s/track?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting /track endpoint: %v", err)
	}
	defer resp.Body.Close()
	got := resp.StatusCode
	expected := http.StatusNotFound
	if got != expected {
		t.Fatalf("invalid status code received for /track endpoint. expected %d got %d", expected, got)
	}
}

func reportedEmail(t *testing.T, ctx *testContext, rid string) {
	resp, err := http.Get(fmt.Sprintf("%s/report?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting /report endpoint: %v", err)
	}
	got := resp.StatusCode
	expected := http.StatusNoContent
	if got != expected {
		t.Fatalf("invalid status code received for /report endpoint. expected %d got %d", expected, got)
	}
}

func reportEmail404(t *testing.T, ctx *testContext, rid string) {
	resp, err := http.Get(fmt.Sprintf("%s/report?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting /report endpoint: %v", err)
	}
	got := resp.StatusCode
	expected := http.StatusNotFound
	if got != expected {
		t.Fatalf("invalid status code received for /report endpoint. expected %d got %d", expected, got)
	}
}

func clickLink(t *testing.T, ctx *testContext, rid string, expectedHTML string) {
	resp, err := http.Get(fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting / endpoint: %v", err)
	}
	defer resp.Body.Close()
	got, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("error reading payload from / endpoint response: %v", err)
	}
	if !bytes.Equal(got, []byte(expectedHTML)) {
		t.Fatalf("invalid response received from / endpoint. expected %s got %s", got, expectedHTML)
	}
}

func clickLink404(t *testing.T, ctx *testContext, rid string) {
	resp, err := http.Get(fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting / endpoint: %v", err)
	}
	defer resp.Body.Close()
	got := resp.StatusCode
	expected := http.StatusNotFound
	if got != expected {
		t.Fatalf("invalid status code received for / endpoint. expected %d got %d", expected, got)
	}
}

func transparencyRequest(t *testing.T, ctx *testContext, r models.Result, rid, path string) {
	resp, err := http.Get(fmt.Sprintf("%s%s?%s=%s", ctx.phishServer.URL, path, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting %s endpoint: %v", path, err)
	}
	defer resp.Body.Close()
	got := resp.StatusCode
	expected := http.StatusOK
	if got != expected {
		t.Fatalf("invalid status code received for / endpoint. expected %d got %d", expected, got)
	}
	tr := &TransparencyResponse{}
	err = json.NewDecoder(resp.Body).Decode(tr)
	if err != nil {
		t.Fatalf("error unmarshaling transparency request: %v", err)
	}
	expectedResponse := &TransparencyResponse{
		ContactAddress: ctx.config.ContactAddress,
		SendDate:       r.SendDate,
		Server:         config.ServerName,
	}
	if !reflect.DeepEqual(tr, expectedResponse) {
		t.Fatalf("unexpected transparency response received. expected %v got %v", expectedResponse, tr)
	}
}

func TestOpenedPhishingEmail(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	campaign := getFirstCampaign(t)
	result := campaign.Results[0]
	if result.Status != models.StatusSending {
		t.Fatalf("unexpected result status received. expected %s got %s", models.StatusSending, result.Status)
	}

	openEmail(t, ctx, result.RId)

	campaign = getFirstCampaign(t)
	result = campaign.Results[0]
	lastEvent := campaign.Events[len(campaign.Events)-1]
	if result.Status != models.EventOpened {
		t.Fatalf("unexpected result status received. expected %s got %s", models.EventOpened, result.Status)
	}
	if lastEvent.Message != models.EventOpened {
		t.Fatalf("unexpected event status received. expected %s got %s", lastEvent.Message, models.EventOpened)
	}
	if result.ModifiedDate != lastEvent.Time {
		t.Fatalf("unexpected result modified date received. expected %s got %s", lastEvent.Time, result.ModifiedDate)
	}
}

func TestReportedPhishingEmail(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	campaign := getFirstCampaign(t)
	result := campaign.Results[0]
	if result.Status != models.StatusSending {
		t.Fatalf("unexpected result status received. expected %s got %s", models.StatusSending, result.Status)
	}

	reportedEmail(t, ctx, result.RId)

	campaign = getFirstCampaign(t)
	result = campaign.Results[0]
	lastEvent := campaign.Events[len(campaign.Events)-1]

	if result.Reported != true {
		t.Fatalf("unexpected result report status received. expected %v got %v", true, result.Reported)
	}
	if lastEvent.Message != models.EventReported {
		t.Fatalf("unexpected event status received. expected %s got %s", lastEvent.Message, models.EventReported)
	}
	if result.ModifiedDate != lastEvent.Time {
		t.Fatalf("unexpected result modified date received. expected %s got %s", lastEvent.Time, result.ModifiedDate)
	}
}

func TestClickedPhishingLinkAfterOpen(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	campaign := getFirstCampaign(t)
	result := campaign.Results[0]
	if result.Status != models.StatusSending {
		t.Fatalf("unexpected result status received. expected %s got %s", models.StatusSending, result.Status)
	}

	openEmail(t, ctx, result.RId)
	clickLink(t, ctx, result.RId, campaign.Page.HTML)

	campaign = getFirstCampaign(t)
	result = campaign.Results[0]
	lastEvent := campaign.Events[len(campaign.Events)-1]
	if result.Status != models.EventClicked {
		t.Fatalf("unexpected result status received. expected %s got %s", models.EventClicked, result.Status)
	}
	if lastEvent.Message != models.EventClicked {
		t.Fatalf("unexpected event status received. expected %s got %s", lastEvent.Message, models.EventClicked)
	}
	if result.ModifiedDate != lastEvent.Time {
		t.Fatalf("unexpected result modified date received. expected %s got %s", lastEvent.Time, result.ModifiedDate)
	}
}

func TestNoRecipientID(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	resp, err := http.Get(fmt.Sprintf("%s/track", ctx.phishServer.URL))
	if err != nil {
		t.Fatalf("error requesting /track endpoint: %v", err)
	}
	got := resp.StatusCode
	expected := http.StatusNotFound
	if got != expected {
		t.Fatalf("invalid status code received for /track endpoint. expected %d got %d", expected, got)
	}

	resp, err = http.Get(ctx.phishServer.URL)
	if err != nil {
		t.Fatalf("error requesting /track endpoint: %v", err)
	}
	got = resp.StatusCode
	if got != expected {
		t.Fatalf("invalid status code received for / endpoint. expected %d got %d", expected, got)
	}
}

func TestInvalidRecipientID(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	rid := "XXXXXXXXXX"
	openEmail404(t, ctx, rid)
	clickLink404(t, ctx, rid)
	reportEmail404(t, ctx, rid)
}

func TestCompletedCampaignClick(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	campaign := getFirstCampaign(t)
	result := campaign.Results[0]
	if result.Status != models.StatusSending {
		t.Fatalf("unexpected result status received. expected %s got %s", models.StatusSending, result.Status)
	}

	openEmail(t, ctx, result.RId)

	campaign = getFirstCampaign(t)
	result = campaign.Results[0]
	if result.Status != models.EventOpened {
		t.Fatalf("unexpected result status received. expected %s got %s", models.EventOpened, result.Status)
	}

	models.CompleteCampaign(campaign.Id, 1)
	openEmail404(t, ctx, result.RId)
	clickLink404(t, ctx, result.RId)

	campaign = getFirstCampaign(t)
	result = campaign.Results[0]
	if result.Status != models.EventOpened {
		t.Fatalf("unexpected result status received. expected %s got %s", models.EventOpened, result.Status)
	}
}

func TestRobotsHandler(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	resp, err := http.Get(fmt.Sprintf("%s/robots.txt", ctx.phishServer.URL))
	if err != nil {
		t.Fatalf("error requesting /robots.txt endpoint: %v", err)
	}
	defer resp.Body.Close()
	got := resp.StatusCode
	expectedStatus := http.StatusOK
	if got != expectedStatus {
		t.Fatalf("invalid status code received for /track endpoint. expected %d got %d", expectedStatus, got)
	}
	expected := []byte("User-agent: *\nDisallow: /\n")
	body, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("error reading response body from /robots.txt endpoint: %v", err)
	}
	if !bytes.Equal(body, expected) {
		t.Fatalf("invalid robots.txt response received. expected %s got %s", expected, body)
	}
}

func TestInvalidPreviewID(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	bogusRId := fmt.Sprintf("%sbogus", models.PreviewPrefix)
	openEmail404(t, ctx, bogusRId)
	clickLink404(t, ctx, bogusRId)
	reportEmail404(t, ctx, bogusRId)
}

func TestPreviewTrack(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	req := getFirstEmailRequest(t)
	openEmail(t, ctx, req.RId)
}

func TestPreviewClick(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	req := getFirstEmailRequest(t)
	clickLink(t, ctx, req.RId, req.Page.HTML)
}

func TestInvalidTransparencyRequest(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	bogusRId := fmt.Sprintf("bogus%s", TransparencySuffix)
	openEmail404(t, ctx, bogusRId)
	clickLink404(t, ctx, bogusRId)
	reportEmail404(t, ctx, bogusRId)
}

func TestTransparencyRequest(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	campaign := getFirstCampaign(t)
	result := campaign.Results[0]
	rid := fmt.Sprintf("%s%s", result.RId, TransparencySuffix)
	transparencyRequest(t, ctx, result, rid, "/")
	transparencyRequest(t, ctx, result, rid, "/track")
	transparencyRequest(t, ctx, result, rid, "/report")

	// And check with the URL encoded version of a +
	rid = fmt.Sprintf("%s%s", result.RId, "%2b")
	transparencyRequest(t, ctx, result, rid, "/")
	transparencyRequest(t, ctx, result, rid, "/track")
	transparencyRequest(t, ctx, result, rid, "/report")
}

func TestScannerFilter(t *testing.T) {
	botfilter.Configure(true, true, nil)
	defer botfilter.Configure(false, false, nil)

	ctx := setupTest(t)
	defer tearDown(t, ctx)
	rid := getFirstCampaign(t).Results[0].RId
	url := fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid)

	// A scanner User-Agent gets a benign 404 and records no click.
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "Googlebot/2.1 (+http://www.google.com/bot.html)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("error requesting / as scanner: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("scanner should receive a benign 404, got %d", resp.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.StatusSending {
		t.Fatalf("scanner GET must not record a click; status is %s", s)
	}

	// A real browser records the click.
	req2, _ := http.NewRequest("GET", url, nil)
	req2.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("error requesting / as browser: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("browser should receive the landing page (200), got %d", resp2.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.EventClicked {
		t.Fatalf("browser GET should record a click, got %s", s)
	}
}

func TestLandingScope(t *testing.T) {
	// The test client connects from loopback; scope it out first.
	if err := netscope.Configure(true, []string{"203.0.113.0/24"}); err != nil {
		t.Fatalf("configure netscope: %v", err)
	}
	defer func() { netscope.Configure(false, nil) }()

	ctx := setupTest(t)
	defer tearDown(t, ctx)
	rid := getFirstCampaign(t).Results[0].RId
	url := fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid)

	// Out-of-scope client IP: benign 404, no click recorded.
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("error requesting /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("out-of-scope client should get a benign 404, got %d", resp.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.StatusSending {
		t.Fatalf("out-of-scope GET must not record a click; status is %s", s)
	}

	// Bring loopback into scope: the click is recorded.
	if err := netscope.Configure(true, []string{"127.0.0.0/8", "::1/128"}); err != nil {
		t.Fatalf("reconfigure netscope: %v", err)
	}
	resp2, err := http.Get(url)
	if err != nil {
		t.Fatalf("error requesting /: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("in-scope client should get the landing page (200), got %d", resp2.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.EventClicked {
		t.Fatalf("in-scope GET should record a click, got %s", s)
	}
}

func TestReplayProtection(t *testing.T) {
	replayguard.Configure(true)
	defer replayguard.Configure(false)

	ctx := setupTest(t)
	defer tearDown(t, ctx)
	// The default campaign page is single-stage.
	rid := getFirstCampaign(t).Results[0].RId
	url := fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid)

	// First visit lands normally and records the click.
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("error on first visit: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first visit should serve the page (200), got %d", resp.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.EventClicked {
		t.Fatalf("first visit should record a click, got %s", s)
	}

	// A second visit is a replay and gets a benign 404.
	resp2, err := http.Get(url)
	if err != nil {
		t.Fatalf("error on replay visit: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Fatalf("replay visit should get a benign 404, got %d", resp2.StatusCode)
	}
}

func TestCountryScope(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	// cwd is now the project root, so the bundled db path resolves.
	if err := geoscope.Configure(true, []string{"US"}, "static/db/geolite2-city.mmdb"); err != nil {
		t.Fatalf("configure geoscope: %v", err)
	}
	defer func() { geoscope.Configure(false, nil, "") }()

	rid := getFirstCampaign(t).Results[0].RId
	url := fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid)

	// A client in an out-of-scope country (1.1.1.1 -> AU) gets a benign 404.
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("X-Forwarded-For", "1.1.1.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("error requesting /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("out-of-country client should get a benign 404, got %d", resp.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.StatusSending {
		t.Fatalf("out-of-country GET must not record a click; status is %s", s)
	}

	// A client in an in-scope country (8.8.8.8 -> US) records the click.
	req2, _ := http.NewRequest("GET", url, nil)
	req2.Header.Set("X-Forwarded-For", "8.8.8.8")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("error requesting /: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("in-country client should get the landing page (200), got %d", resp2.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.EventClicked {
		t.Fatalf("in-country GET should record a click, got %s", s)
	}
}

func TestConfigurableTrackReportPaths(t *testing.T) {
	// Configure non-default track/report path segments before the phishing
	// server registers its routes.
	config.TrackPath = "collect"
	config.ReportPath = "flag"
	defer func() { config.TrackPath = "track"; config.ReportPath = "report" }()

	ctx := setupTest(t)
	defer tearDown(t, ctx)
	rid := getFirstCampaign(t).Results[0].RId

	// The custom tracking path serves the pixel.
	resp, err := http.Get(fmt.Sprintf("%s/collect?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting custom track path: %v", err)
	}
	defer resp.Body.Close()
	got, _ := ioutil.ReadAll(resp.Body)
	expected, _ := ioutil.ReadFile("static/images/pixel.png")
	if !bytes.Equal(got, expected) {
		t.Fatalf("custom track path should serve the tracking pixel")
	}

	// The custom report path accepts a report.
	resp2, err := http.Get(fmt.Sprintf("%s/flag?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid))
	if err != nil {
		t.Fatalf("error requesting custom report path: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNoContent {
		t.Fatalf("custom report path should accept a report, got %d", resp2.StatusCode)
	}
}

func TestMultiStageWalkthrough(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)

	// Multi-stage requires signed path tokens; enable them (with a path prefix)
	// for this test only.
	phishurl.Configure([]byte("multistage-test-key-abcdef123456"), "account")
	defer func() { phishurl.Default = nil }()

	p := models.Page{
		Name:        "Multi Stage Page",
		HTML:        "<html><body>STAGE0</body></html>",
		UserId:      1,
		RedirectURL: "http://example.com/done",
		Stages: models.PageStages{
			{Slug: "verify", HTML: "<html><body>STAGE1</body></html>"},
		},
	}
	if err := models.PostPage(&p); err != nil {
		t.Fatalf("error posting multi-stage page: %v", err)
	}
	smtp, _ := models.GetSMTP(1, 1)
	template, _ := models.GetTemplate(1, 1)
	group, _ := models.GetGroup(1, 1)
	campaign := models.Campaign{Name: "Multi stage campaign", URL: ctx.phishServer.URL}
	campaign.UserId = 1
	campaign.Template = template
	campaign.Page = p
	campaign.SMTP = smtp
	campaign.Groups = []models.Group{group}
	if err := models.PostCampaign(&campaign, campaign.UserId); err != nil {
		t.Fatalf("error creating campaign: %v", err)
	}
	rid := campaign.Results[0].RId

	noRedirect := http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}

	// GET the stage-0 token URL -> stage-0 content.
	token0 := phishurl.Default.Encode(phishurl.Token{RID: rid, Stage: 0})
	body := httpGetBody(t, ctx.phishServer.URL+"/"+token0)
	if !strings.Contains(body, "STAGE0") {
		t.Fatalf("stage 0 GET should serve stage-0 content, got: %s", body)
	}

	// POST stage 0 -> 302 advance to a stage-1 token URL.
	resp, err := noRedirect.PostForm(ctx.phishServer.URL+"/"+token0, url.Values{"u": {"x"}})
	if err != nil {
		t.Fatalf("error posting stage 0: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("stage 0 POST should advance with 302, got %d", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("no Location on advance: %v", err)
	}
	tok, ok := tokenFromPath(loc.Path)
	if !ok || tok.RID != rid || tok.Stage != 1 {
		t.Fatalf("advance Location should carry a stage-1 token for the recipient, got %+v (ok=%v) path=%s", tok, ok, loc.Path)
	}
	if !strings.Contains(loc.Path, "verify") {
		t.Fatalf("advance Location should include the stage slug, got %s", loc.Path)
	}
	if !strings.Contains(loc.Path, "account/") {
		t.Fatalf("advance Location should include the configured path prefix, got %s", loc.Path)
	}

	// GET the stage-1 URL -> stage-1 content.
	body = httpGetBody(t, loc.String())
	if !strings.Contains(body, "STAGE1") {
		t.Fatalf("stage 1 GET should serve stage-1 content, got: %s", body)
	}

	// The stage-1 visit is recorded with its stage, so reporting can show how
	// far the recipient walked.
	reloaded, err := models.GetCampaign(campaign.Id, 1)
	if err != nil {
		t.Fatalf("error reloading campaign: %v", err)
	}
	foundStage1 := false
	for _, ev := range reloaded.Events {
		if strings.Contains(ev.Details, "\"stage\":1") {
			foundStage1 = true
		}
	}
	if !foundStage1 {
		t.Fatalf("expected an event recorded at stage 1")
	}

	// POST the final stage -> 302 finish to the redirect URL.
	resp, err = noRedirect.PostForm(loc.String(), url.Values{"code": {"123"}})
	if err != nil {
		t.Fatalf("error posting final stage: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("final stage POST should finish with 302, got %d", resp.StatusCode)
	}
	finalLoc, _ := resp.Location()
	if finalLoc.String() != "http://example.com/done" {
		t.Fatalf("final redirect should be the configured URL, got %s", finalLoc.String())
	}
}

func TestBenignResponse(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	bad := fmt.Sprintf("%s/?%s=INVALIDRID0", ctx.phishServer.URL, models.RecipientParameter)

	// Default: serves the editable benign HTML page with a 404 and text/html.
	resp, err := http.Get(bad)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	body, _ := ioutil.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("benign default should be 404, got %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("benign default should be text/html, got %q", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(string(body), "This page") {
		t.Fatalf("benign HTML page not served, got: %s", body)
	}

	// Redirect mode: non-targets are sent to a real site instead.
	old := config.BenignRedirectURL
	config.BenignRedirectURL = "https://real.example.com/"
	defer func() { config.BenignRedirectURL = old }()
	noRedirect := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp2, err := noRedirect.Get(bad)
	if err != nil {
		t.Fatalf("get redirect: %v", err)
	}
	resp2.Body.Close()
	loc, _ := resp2.Location()
	if resp2.StatusCode != http.StatusFound || loc == nil || loc.String() != "https://real.example.com/" {
		t.Fatalf("benign redirect mode: got %d loc=%v", resp2.StatusCode, loc)
	}
}

func TestMultiStageBranching(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	phishurl.Configure([]byte("branch-test-key-abcdef123456"), "account")
	defer func() { phishurl.Default = nil }()

	p := models.Page{
		Name:        "Branching Page",
		HTML:        "<html><body>STAGE0<form><input name=\"email\"/></form></body></html>",
		UserId:      1,
		RedirectURL: "https://example.com/done",
		Stages: models.PageStages{
			{
				Slug: "verify",
				HTML: "<html><body>STAGE1<form><input name=\"pw\" type=\"password\"/></form></body></html>",
				Rules: []models.PageStageRule{
					{Field: "pw", Op: "empty", Action: "reprompt", Message: "Incorrect password, try again."},
				},
			},
		},
	}
	if err := models.PostPage(&p); err != nil {
		t.Fatalf("post page: %v", err)
	}
	smtp, _ := models.GetSMTP(1, 1)
	template, _ := models.GetTemplate(1, 1)
	group, _ := models.GetGroup(1, 1)
	campaign := models.Campaign{Name: "Branch campaign", URL: ctx.phishServer.URL}
	campaign.UserId = 1
	campaign.Template = template
	campaign.Page = p
	campaign.SMTP = smtp
	campaign.Groups = []models.Group{group}
	if err := models.PostCampaign(&campaign, campaign.UserId); err != nil {
		t.Fatalf("post campaign: %v", err)
	}
	rid := campaign.Results[0].RId

	noRedirect := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Advance from stage 0 to stage 1.
	token0 := phishurl.Default.Encode(phishurl.Token{RID: rid, Stage: 0})
	resp, err := noRedirect.PostForm(ctx.phishServer.URL+"/"+token0, url.Values{"email": {"a@b.c"}})
	if err != nil {
		t.Fatalf("post stage 0: %v", err)
	}
	resp.Body.Close()
	loc, _ := resp.Location()
	if resp.StatusCode != http.StatusFound || loc == nil {
		t.Fatalf("stage 0 should advance, got %d", resp.StatusCode)
	}

	// Stage 1 with EMPTY password -> reprompt (200, banner, no redirect).
	resp2, err := noRedirect.PostForm(loc.String(), url.Values{"pw": {""}})
	if err != nil {
		t.Fatalf("post stage 1 empty: %v", err)
	}
	body, _ := ioutil.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("empty password should reprompt with 200, got %d", resp2.StatusCode)
	}
	if !strings.Contains(string(body), "Incorrect password") || !strings.Contains(string(body), "STAGE1") {
		t.Fatalf("reprompt should re-serve stage 1 with the error, got: %s", body)
	}

	// Stage 1 with a password -> no rule matches -> linear finish (redirect).
	resp3, err := noRedirect.PostForm(loc.String(), url.Values{"pw": {"hunter2"}})
	if err != nil {
		t.Fatalf("post stage 1 filled: %v", err)
	}
	resp3.Body.Close()
	final, _ := resp3.Location()
	if resp3.StatusCode != http.StatusFound || final == nil || final.String() != "https://example.com/done" {
		t.Fatalf("filled password should finish to redirect, got %d loc=%v", resp3.StatusCode, final)
	}
}

func httpGetBody(t *testing.T, url string) string {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body of %s: %v", url, err)
	}
	return string(b)
}

func TestRedirectTemplating(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)
	p := models.Page{
		Name:        "Redirect Page",
		HTML:        "<html>Test</html>",
		UserId:      1,
		RedirectURL: "http://example.com/{{.RId}}",
	}
	err := models.PostPage(&p)
	if err != nil {
		t.Fatalf("error posting new page: %v", err)
	}
	smtp, _ := models.GetSMTP(1, 1)
	template, _ := models.GetTemplate(1, 1)
	group, _ := models.GetGroup(1, 1)

	campaign := models.Campaign{Name: "Redirect campaign"}
	campaign.UserId = 1
	campaign.Template = template
	campaign.Page = p
	campaign.SMTP = smtp
	campaign.Groups = []models.Group{group}
	err = models.PostCampaign(&campaign, campaign.UserId)
	if err != nil {
		t.Fatalf("error creating campaign: %v", err)
	}

	client := http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	result := campaign.Results[0]
	resp, err := client.PostForm(fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, result.RId), url.Values{"username": {"test"}, "password": {"test"}})
	if err != nil {
		t.Fatalf("error requesting / endpoint: %v", err)
	}
	defer resp.Body.Close()
	got := resp.StatusCode
	expectedStatus := http.StatusFound
	if got != expectedStatus {
		t.Fatalf("invalid status code received for /track endpoint. expected %d got %d", expectedStatus, got)
	}
	expectedURL := fmt.Sprintf("http://example.com/%s", result.RId)
	gotURL, err := resp.Location()
	if err != nil {
		t.Fatalf("error getting Location header from response: %v", err)
	}
	if gotURL.String() != expectedURL {
		t.Fatalf("invalid redirect received. expected %s got %s", expectedURL, gotURL)
	}
}

// browserHeaders sets the header shape a genuine Chrome top-level navigation
// carries, so the multi-signal classifier scores such a request as human.
func browserHeaders(r *http.Request) {
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	r.Header.Set("Sec-Ch-Ua", `"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"`)
	r.Header.Set("Sec-Fetch-Mode", "navigate")
	r.Header.Set("Sec-Fetch-User", "?1")
}

// TestObfuscatePage verifies that a campaign with ObfuscatePage set serves the
// landing page wrapped in the JS bootstrap: the page's own content is absent
// from the raw body (so a static scanner can't read it) and the decoder is
// present (so a real browser reassembles it).
func TestObfuscatePage(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)

	base := getFirstCampaign(t)
	group, err := models.GetGroupByName("Test Group", 1)
	if err != nil {
		t.Fatalf("error loading group: %v", err)
	}
	oc := models.Campaign{Name: "Obfuscated campaign", ObfuscatePage: true}
	oc.UserId = 1
	oc.Template = base.Template
	oc.Page = base.Page // HTML is "<html>Test</html>"
	oc.SMTP = base.SMTP
	oc.Groups = []models.Group{group}
	if err := models.PostCampaign(&oc, 1); err != nil {
		t.Fatalf("error creating obfuscated campaign: %v", err)
	}
	oc.UpdateStatus(models.CampaignEmailsSent)
	rid := oc.Results[0].RId

	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid), nil)
	browserHeaders(req)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("error requesting obfuscated landing: %v", err)
	}
	defer resp.Body.Close()
	body, _ := ioutil.ReadAll(resp.Body)
	got := string(body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("obfuscated landing should return 200, got %d", resp.StatusCode)
	}
	if strings.Contains(got, "Test") {
		t.Errorf("obfuscated body leaks the page content %q: %s", "Test", got)
	}
	if !strings.Contains(got, "TextDecoder") {
		t.Errorf("obfuscated body is missing the JS bootstrap decoder: %s", got)
	}
	// Sanity: the un-obfuscated (original) campaign still serves the page
	// content in the clear, i.e. obfuscation is opt-in per campaign.
	rid2 := getFirstCampaign(t).Results[0].RId
	req2, _ := http.NewRequest("GET", fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid2), nil)
	browserHeaders(req2)
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("error requesting plain landing: %v", err)
	}
	defer resp2.Body.Close()
	plain, _ := ioutil.ReadAll(resp2.Body)
	if !strings.Contains(string(plain), "Test") {
		t.Errorf("un-obfuscated campaign should serve page content in the clear, got: %s", plain)
	}
	if strings.Contains(string(plain), "TextDecoder") {
		t.Errorf("un-obfuscated campaign must not be wrapped in the obfuscation bootstrap")
	}
}

// TestBrowserCheckInterstitial verifies that a campaign with BrowserCheck set
// serves the "checking your browser" interstitial: the page content is absent
// from the raw body (only the challenge + opaque payload are served) while the
// challenge markers are present, so a real browser can pass and reveal it.
func TestBrowserCheckInterstitial(t *testing.T) {
	ctx := setupTest(t)
	defer tearDown(t, ctx)

	base := getFirstCampaign(t)
	group, err := models.GetGroupByName("Test Group", 1)
	if err != nil {
		t.Fatalf("error loading group: %v", err)
	}
	bc := models.Campaign{Name: "Browser-check campaign", BrowserCheck: true}
	bc.UserId = 1
	bc.Template = base.Template
	bc.Page = base.Page // HTML is "<html>Test</html>"
	bc.SMTP = base.SMTP
	bc.Groups = []models.Group{group}
	if err := models.PostCampaign(&bc, 1); err != nil {
		t.Fatalf("error creating browser-check campaign: %v", err)
	}
	bc.UpdateStatus(models.CampaignEmailsSent)
	rid := bc.Results[0].RId

	req, _ := http.NewRequest("GET", fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid), nil)
	browserHeaders(req)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("error requesting browser-check landing: %v", err)
	}
	defer resp.Body.Close()
	body, _ := ioutil.ReadAll(resp.Body)
	got := string(body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("browser-check landing should return 200, got %d", resp.StatusCode)
	}
	if strings.Contains(got, "Test") {
		t.Errorf("interstitial body leaks the page content %q: %s", "Test", got)
	}
	for _, marker := range []string{"Checking your browser", "setTimeout", "TextDecoder"} {
		if !strings.Contains(got, marker) {
			t.Errorf("interstitial body missing challenge marker %q", marker)
		}
	}
}

// TestRequestClassifier verifies the multi-signal classifier: a spoofed-UA
// library request (browser UA, library header shape) gets the benign page and
// records no click, while a genuine browser request lands and records a click.
func TestRequestClassifier(t *testing.T) {
	classify.Configure(true, 40, false, nil)
	defer classify.Configure(false, 0, false, nil)

	ctx := setupTest(t)
	defer tearDown(t, ctx)
	rid := getFirstCampaign(t).Results[0].RId
	url := fmt.Sprintf("%s/?%s=%s", ctx.phishServer.URL, models.RecipientParameter, rid)

	// Spoofed browser UA but a library header shape (wildcard Accept, no
	// Accept-Language, no client hints): scores as automated → benign 404.
	badReq, _ := http.NewRequest("GET", url, nil)
	badReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
	badReq.Header.Set("Accept", "*/*")
	badResp, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatalf("error on classified-bot request: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusNotFound {
		t.Fatalf("spoofed-UA library should get a benign 404, got %d", badResp.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.StatusSending {
		t.Fatalf("classified-bot GET must not record a click; status is %s", s)
	}

	// A genuine browser navigation lands and records the click.
	goodReq, _ := http.NewRequest("GET", url, nil)
	browserHeaders(goodReq)
	goodResp, err := http.DefaultClient.Do(goodReq)
	if err != nil {
		t.Fatalf("error on browser request: %v", err)
	}
	goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusOK {
		t.Fatalf("genuine browser should get the landing page (200), got %d", goodResp.StatusCode)
	}
	if s := getFirstCampaign(t).Results[0].Status; s != models.EventClicked {
		t.Fatalf("genuine browser GET should record a click, got %s", s)
	}
}

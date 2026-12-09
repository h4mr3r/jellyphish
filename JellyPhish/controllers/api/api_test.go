package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gophish/gophish/authz"
	"github.com/gophish/gophish/config"
	"github.com/gophish/gophish/models"
)

type testContext struct {
	apiKey    string
	config    *config.Config
	apiServer *Server
	admin     models.User
}

func setupTest(t *testing.T) *testContext {
	conf := &config.Config{
		DBName:         "sqlite3",
		DBPath:         ":memory:",
		MigrationsPath: "../../db/db_sqlite3/migrations/",
	}
	err := models.Setup(conf)
	if err != nil {
		t.Fatalf("Failed creating database: %v", err)
	}
	ctx := &testContext{}
	ctx.config = conf
	// Get the API key to use for these tests
	u, err := models.GetUser(1)
	if err != nil {
		t.Fatalf("error getting admin user: %v", err)
	}
	ctx.apiKey = u.ApiKey
	ctx.admin = u
	ctx.apiServer = NewServer()
	return ctx
}

func createTestData(t *testing.T) {
	// Add a group
	group := models.Group{Name: "Test Group"}
	group.Targets = []models.Target{
		models.Target{BaseRecipient: models.BaseRecipient{Email: "test1@example.com", FirstName: "First", LastName: "Example"}},
		models.Target{BaseRecipient: models.BaseRecipient{Email: "test2@example.com", FirstName: "Second", LastName: "Example"}},
	}
	group.UserId = 1
	models.PostGroup(&group)

	// Add a template
	template := models.Template{Name: "Test Template"}
	template.Subject = "Test subject"
	template.Text = "Text text"
	template.HTML = "<html>Test</html>"
	template.UserId = 1
	models.PostTemplate(&template)

	// Add a landing page
	p := models.Page{Name: "Test Page"}
	p.HTML = "<html>Test</html>"
	p.UserId = 1
	models.PostPage(&p)

	// Add a sending profile
	smtp := models.SMTP{Name: "Test Page"}
	smtp.UserId = 1
	smtp.Host = "example.com"
	smtp.FromAddress = "test@test.com"
	models.PostSMTP(&smtp)

	// Setup and "launch" our campaign
	// Set the status such that no emails are attempted
	c := models.Campaign{Name: "Test campaign"}
	c.UserId = 1
	c.Template = template
	c.Page = p
	c.SMTP = smtp
	c.Groups = []models.Group{group}
	models.PostCampaign(&c, c.UserId)
	c.UpdateStatus(models.CampaignEmailsSent)
}

func TestReportResultFromProxy(t *testing.T) {
	ctx := setupTest(t)
	createTestData(t)
	campaigns, err := models.GetCampaigns(1)
	if err != nil || len(campaigns) == 0 || len(campaigns[0].Results) == 0 {
		t.Fatalf("no campaign/results in test data: %v", err)
	}
	rid := campaigns[0].Results[0].RId

	report := func(action string) *httptest.ResponseRecorder {
		body := bytes.NewBufferString(`{"address":"203.0.113.9","user_agent":"Mozilla/5.0 Chrome/120"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/results/"+rid+"/"+action, body)
		req.Header.Set("Authorization", "Bearer "+ctx.apiKey)
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		ctx.apiServer.handler.ServeHTTP(rr, req)
		return rr
	}

	// A click reported by the proxy updates the result status.
	rr := report("click")
	if rr.Code != http.StatusOK {
		t.Fatalf("click report: expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}
	updated, _ := models.GetResult(rid)
	if updated.Status != models.EventClicked {
		t.Fatalf("expected Clicked status after proxy report, got %s", updated.Status)
	}

	// A submit escalates the status.
	if rr := report("submit"); rr.Code != http.StatusOK {
		t.Fatalf("submit report: expected 200, got %d", rr.Code)
	}
	updated, _ = models.GetResult(rid)
	if updated.Status != models.EventDataSubmit {
		t.Fatalf("expected Submitted status, got %s", updated.Status)
	}

	// Unknown action is rejected.
	if rr := report("bogus"); rr.Code != http.StatusBadRequest {
		t.Fatalf("unknown action should be 400, got %d", rr.Code)
	}
	// A request without an API key is rejected by the middleware.
	noAuth := httptest.NewRequest(http.MethodPost, "/api/results/"+rid+"/click", nil)
	rrNo := httptest.NewRecorder()
	ctx.apiServer.handler.ServeHTTP(rrNo, noAuth)
	if rrNo.Code == http.StatusOK {
		t.Fatal("request without an API key should not succeed")
	}
}

func TestEngagementStatus(t *testing.T) {
	ctx := setupTest(t)

	// Default: kill switch clear, controls listed.
	rr := httptest.NewRecorder()
	ctx.apiServer.Engagement(rr, httptest.NewRequest(http.MethodGet, "/api/engagement", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	var st EngagementStatus
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if st.KillSwitchEngaged {
		t.Fatal("kill switch should be clear by default")
	}
	if len(st.Controls) == 0 {
		t.Fatal("expected safety/OPSEC controls to be listed")
	}

	// Engaging the kill switch is reflected in the status.
	authz.Default.Kill()
	defer authz.Default.Revive()
	rr2 := httptest.NewRecorder()
	ctx.apiServer.Engagement(rr2, httptest.NewRequest(http.MethodGet, "/api/engagement", nil))
	var st2 EngagementStatus
	if err := json.Unmarshal(rr2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !st2.KillSwitchEngaged {
		t.Fatal("kill switch should report engaged after Kill()")
	}
}

func TestSiteImportBaseHref(t *testing.T) {
	ctx := setupTest(t)
	h := "<html><head></head><body><img src=\"/test.png\"/></body></html>"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, h)
	}))
	expected := fmt.Sprintf("<html><head><base href=\"%s\"/></head><body><img src=\"/test.png\"/>\n</body></html>", ts.URL)
	defer ts.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/import/site",
		bytes.NewBuffer([]byte(fmt.Sprintf(`
			{
				"url" : "%s",
				"include_resources" : false
			}
		`, ts.URL))))
	req.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	ctx.apiServer.ImportSite(response, req)
	cs := cloneResponse{}
	err := json.NewDecoder(response.Body).Decode(&cs)
	if err != nil {
		t.Fatalf("error decoding response: %v", err)
	}
	if cs.HTML != expected {
		t.Fatalf("unexpected response received. expected %s got %s", expected, cs.HTML)
	}
}

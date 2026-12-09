package api

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gophish/gophish/models"
)

func TestCampaignReportXLSX(t *testing.T) {
	ctx := setupTest(t)
	createTestData(t)

	campaigns, err := models.GetCampaigns(1)
	if err != nil || len(campaigns) == 0 || len(campaigns[0].Results) == 0 {
		t.Fatalf("no campaign/results in test data: %v", err)
	}
	c := campaigns[0]
	rid := c.Results[0].RId
	email := c.Results[0].Email

	// Drive a click so the report has a recipient activity event to render.
	click := httptest.NewRequest(http.MethodPost, "/api/results/"+rid+"/click",
		bytes.NewBufferString(`{"address":"203.0.113.9","user_agent":"Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537.36"}`))
	click.Header.Set("Authorization", "Bearer "+ctx.apiKey)
	click.Header.Set("Content-Type", "application/json")
	clickRR := httptest.NewRecorder()
	ctx.apiServer.handler.ServeHTTP(clickRR, click)
	if clickRR.Code != http.StatusOK {
		t.Fatalf("seed click failed: %d (%s)", clickRR.Code, clickRR.Body.String())
	}

	// Download the report.
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/campaigns/%d/report.xlsx", c.Id), nil)
	req.Header.Set("Authorization", "Bearer "+ctx.apiKey)
	rr := httptest.NewRecorder()
	ctx.apiServer.handler.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("report download: expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); !strings.Contains(ct, "spreadsheetml.sheet") {
		t.Errorf("unexpected Content-Type %q", ct)
	}
	if cd := rr.Header().Get("Content-Disposition"); !strings.Contains(cd, ".xlsx") {
		t.Errorf("unexpected Content-Disposition %q", cd)
	}

	// The body is a valid xlsx (zip) listing the sheets and carrying the recipient.
	data := rr.Body.Bytes()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("report body is not a valid zip: %v", err)
	}
	contents := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		contents[f.Name] = string(b)
	}
	wb, ok := contents["xl/workbook.xml"]
	if !ok {
		t.Fatal("workbook.xml missing from report")
	}
	for _, name := range []string{"Statistics", "Campaign Results", "Raw Events"} {
		if !strings.Contains(wb, `name="`+name+`"`) {
			t.Errorf("report missing sheet %q", name)
		}
	}
	// The clicked recipient should appear in the Campaign Results sheet.
	if results := contents["xl/worksheets/sheet2.xml"]; !strings.Contains(results, email) {
		t.Errorf("Campaign Results sheet missing recipient %q", email)
	}
	// Method other than GET is rejected.
	post := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/campaigns/%d/report.xlsx", c.Id), nil)
	post.Header.Set("Authorization", "Bearer "+ctx.apiKey)
	postRR := httptest.NewRecorder()
	ctx.apiServer.handler.ServeHTTP(postRR, post)
	if postRR.Code == http.StatusOK {
		t.Errorf("POST to report endpoint should not succeed, got %d", postRR.Code)
	}
}

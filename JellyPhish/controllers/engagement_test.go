package controllers

import (
	"bytes"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gophish/gophish/controllers/api"
	"github.com/gophish/gophish/models"
)

// TestEngagementPageRenders exercises the full server-side render of the
// engagement page (base + nav + engagement + flashes) so a template field or
// syntax error is caught without needing an authenticated session.
func TestEngagementPageRenders(t *testing.T) {
	// getTemplate resolves paths relative to the repo root.
	wd, _ := os.Getwd()
	if err := os.Chdir(".."); err != nil {
		t.Fatalf("chdir: %v", err)
	}
	defer os.Chdir(wd)

	render := func(killed bool) string {
		params := templateParams{
			Title:        "Engagement",
			User:         models.User{Username: "admin"},
			Token:        "test-token",
			Version:      "test",
			ModifySystem: true,
			Engagement: &api.EngagementStatus{
				KillSwitchEngaged: killed,
				GeneratedAt:       time.Now(),
				Controls: []api.Control{
					{Name: "Authorization gate", Category: "safety", Active: false, Detail: "not enforced",
						Help: "Restrict sending to approved domains.", Config: `"authorization": { "enforce": true }`},
					{Name: "Signed path-token URLs", Category: "opsec", Active: true, Detail: "signed path tokens",
						Help: "Replace ?show= with a signed token.", Config: `"path_tokens": { "key": "secret" }`},
				},
			},
		}
		tmpl := getTemplate(httptest.NewRecorder(), "engagement")
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, "base", params); err != nil {
			t.Fatalf("render error: %v", err)
		}
		return buf.String()
	}

	// Kill switch clear: shows the "engage" control, the listed controls, and the
	// per-control "how to set up" help with the config snippet.
	out := render(false)
	for _, want := range []string{
		"Engage kill switch", "Authorization gate", "Signed path-token URLs", "/api/engagement",
		"How to set up", "path_tokens", "Replace ?show= with a signed token.",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered page missing %q", want)
		}
	}

	// Kill switch engaged: shows the danger banner and the clear action.
	out = render(true)
	for _, want := range []string{"Kill switch is ENGAGED", "Clear kill switch"} {
		if !strings.Contains(out, want) {
			t.Fatalf("engaged page missing %q", want)
		}
	}
}

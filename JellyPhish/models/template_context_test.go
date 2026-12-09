package models

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/gophish/gophish/evilginx"
	"github.com/gophish/gophish/phishurl"
	check "gopkg.in/check.v1"
)

type mockTemplateContext struct {
	URL         string
	FromAddress string
	AiTM        bool
	EncKey      string
}

func (m mockTemplateContext) getFromAddress() string {
	return m.FromAddress
}

func (m mockTemplateContext) getBaseURL() string {
	return m.URL
}

func (m mockTemplateContext) isAiTM() bool { return m.AiTM }

func (m mockTemplateContext) getEncryptionKey() string { return m.EncKey }

func (s *ModelsSuite) TestNewTemplateContext(c *check.C) {
	r := Result{
		BaseRecipient: BaseRecipient{
			FirstName: "Foo",
			LastName:  "Bar",
			Email:     "foo@bar.com",
		},
		RId: "1234567",
	}
	ctx := mockTemplateContext{
		URL:         "http://example.com",
		FromAddress: "From Address <from@example.com>",
	}
	expected := PhishingTemplateContext{
		URL:           fmt.Sprintf("%s?%s=%s", ctx.URL, RecipientParameter, r.RId),
		BaseURL:       ctx.URL,
		BaseRecipient: r.BaseRecipient,
		TrackingURL:   fmt.Sprintf("%s/track?%s=%s", ctx.URL, RecipientParameter, r.RId),
		From:          "From Address",
		RId:           r.RId,
	}
	expected.Tracker = "<img src='" + expected.TrackingURL + "' alt='' width='1' height='1' style='border:0;width:1px;height:1px' />"
	got, err := NewPhishingTemplateContext(ctx, r.BaseRecipient, r.RId)
	c.Assert(err, check.Equals, nil)
	c.Assert(got, check.DeepEquals, expected)
}

func (s *ModelsSuite) TestTemplateContextAiTMLure(c *check.C) {
	r := Result{BaseRecipient: BaseRecipient{FirstName: "Foo", LastName: "Bar", Email: "foo@bar.com"}, RId: "1234567"}
	ctx := mockTemplateContext{
		URL:         "https://login.phish.example/lure",
		FromAddress: "from@example.com",
		AiTM:        true,
		EncKey:      "shared-campaign-key",
	}
	got, err := NewPhishingTemplateContext(ctx, r.BaseRecipient, r.RId)
	c.Assert(err, check.Equals, nil)

	// The lure is the Evilginx base URL with an encrypted parameter — the rid
	// must not appear in the clear.
	c.Assert(strings.Contains(got.URL, "login.phish.example/lure"), check.Equals, true)
	c.Assert(strings.Contains(got.URL, r.RId), check.Equals, false)
	c.Assert(strings.Contains(got.URL, RecipientParameter+"="), check.Equals, false)

	// The encrypted parameter decodes back to the recipient with the shared key.
	u, err := url.Parse(got.URL)
	c.Assert(err, check.Equals, nil)
	var encoded string
	for _, v := range u.Query() {
		encoded = v[0]
	}
	c.Assert(encoded != "", check.Equals, true)
	params, ok, err := evilginx.ExtractPhishUrlParams(encoded, ctx.EncKey)
	c.Assert(err, check.Equals, nil)
	c.Assert(ok, check.Equals, true)
	c.Assert(params[RecipientParameter], check.Equals, r.RId)
}

func (s *ModelsSuite) TestTemplateContextWithPathTokens(c *check.C) {
	// Enable signed path tokens (with a prefix) for this test only.
	phishurl.Configure([]byte("template-context-test-key-000000"), "account")
	defer func() { phishurl.Default = nil }()

	r := Result{
		BaseRecipient: BaseRecipient{FirstName: "Foo", LastName: "Bar", Email: "foo@bar.com"},
		RId:           "1234567",
	}
	ctx := mockTemplateContext{URL: "http://example.com", FromAddress: "from@example.com"}

	got, err := NewPhishingTemplateContext(ctx, r.BaseRecipient, r.RId)
	c.Assert(err, check.Equals, nil)
	// No recipient query parameter is present in token mode.
	c.Assert(strings.Contains(got.URL, RecipientParameter+"="), check.Equals, false)
	c.Assert(strings.Contains(got.URL, "?"), check.Equals, false)
	// The configured prefix precedes the token.
	c.Assert(strings.Contains(got.URL, "example.com/account/"), check.Equals, true)
	// The token in the path round-trips back to the recipient at stage 0.
	segments := strings.Split(strings.TrimPrefix(got.URL, "http://example.com/"), "/")
	tok, err := phishurl.Default.Decode(segments[len(segments)-1])
	c.Assert(err, check.Equals, nil)
	c.Assert(tok.RID, check.Equals, r.RId)
	c.Assert(tok.Stage, check.Equals, 0)
	// The tracking URL sits under the token path.
	c.Assert(strings.HasSuffix(got.TrackingURL, "/track"), check.Equals, true)
}

// TestPhishingURLForRecipient verifies the results-view URL helper reproduces
// exactly the {{.URL}} value that NewPhishingTemplateContext embeds in the email,
// across the legacy, path-token, and AiTM encodings.
func (s *ModelsSuite) TestPhishingURLForRecipient(c *check.C) {
	r := BaseRecipient{Email: "pat@example.com", FirstName: "Pat", LastName: "T"}
	rid := "abc1234"

	// Legacy recipient query parameter (no path tokens).
	phishurl.Default = nil
	ctx := mockTemplateContext{URL: "http://example.com", FromAddress: "A <a@b.c>"}
	ptx, err := NewPhishingTemplateContext(ctx, r, rid)
	c.Assert(err, check.IsNil)
	got, err := PhishingURLForRecipient(ctx.URL, false, "", rid, r)
	c.Assert(err, check.IsNil)
	c.Assert(got, check.Equals, ptx.URL)

	// Signed path token.
	phishurl.Configure([]byte("results-url-test-key-000000000000"), "ap")
	defer func() { phishurl.Default = nil }()
	ptx, err = NewPhishingTemplateContext(ctx, r, rid)
	c.Assert(err, check.IsNil)
	got, err = PhishingURLForRecipient(ctx.URL, false, "", rid, r)
	c.Assert(err, check.IsNil)
	c.Assert(got, check.Equals, ptx.URL)
	c.Assert(strings.Contains(got, "ap/"), check.Equals, true)
	c.Assert(strings.Contains(got, rid), check.Equals, false) // rid not in the clear
}

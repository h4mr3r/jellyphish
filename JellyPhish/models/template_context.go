package models

import (
	"bytes"
	"net/mail"
	"net/url"
	"path"
	"text/template"

	"github.com/gophish/gophish/config"
	"github.com/gophish/gophish/evilginx"
	"github.com/gophish/gophish/phishurl"
)

// TemplateContext is an interface that allows both campaigns and email
// requests to have a PhishingTemplateContext generated for them.
type TemplateContext interface {
	getFromAddress() string
	getBaseURL() string
	// isAiTM reports whether this is an AiTM (Evilginx) delivery, in which case
	// the URL is the Evilginx lure and the recipient is carried in encrypted
	// lure parameters instead of the normal recipient parameter / signed token.
	isAiTM() bool
	// getEncryptionKey returns the shared key used to encrypt the lure params.
	getEncryptionKey() string
}

// PhishingTemplateContext is the context that is sent to any template, such
// as the email or landing page content.
type PhishingTemplateContext struct {
	From        string
	URL         string
	Tracker     string
	TrackingURL string
	RId         string
	BaseURL     string
	// Stages is populated for a multi-stage page with free navigation enabled:
	// one signed, ready-to-use link per stage, so the landing HTML can render a
	// real navigation bar ({{range .Stages}}<a href="{{.URL}}">{{.Name}}</a>{{end}}).
	Stages []StageLink
	BaseRecipient
}

// StageLink is a single navigable stage exposed to a landing template.
type StageLink struct {
	// Index is the zero-based stage number (0 is the page's own HTML).
	Index int
	// Name is the human label for the stage (falls back to "Stage N").
	Name string
	// Slug is the decorative path segment, if any.
	Slug string
	// URL is the full signed link that serves this stage for this recipient.
	URL string
	// Current marks the stage currently being viewed.
	Current bool
}

// NewPhishingTemplateContext returns a populated PhishingTemplateContext,
// parsing the correct fields from the provided TemplateContext and recipient.
func NewPhishingTemplateContext(ctx TemplateContext, r BaseRecipient, rid string) (PhishingTemplateContext, error) {
	f, err := mail.ParseAddress(ctx.getFromAddress())
	if err != nil {
		return PhishingTemplateContext{}, err
	}
	fn := f.Name
	if fn == "" {
		fn = f.Address
	}
	templateURL, err := ExecuteTemplate(ctx.getBaseURL(), r)
	if err != nil {
		return PhishingTemplateContext{}, err
	}

	// For the base URL, we'll reset the the path and the query
	// This will create a URL in the form of http://example.com
	baseURL, err := url.Parse(templateURL)
	if err != nil {
		return PhishingTemplateContext{}, err
	}
	baseURL.Path = ""
	baseURL.RawQuery = ""

	phishStr, trackStr := phishingURLs(templateURL, rid, ctx.isAiTM(), ctx.getEncryptionKey())

	return PhishingTemplateContext{
		BaseRecipient: r,
		BaseURL:       baseURL.String(),
		URL:           phishStr,
		TrackingURL:   trackStr,
		// Shaped like the spacer pixel legitimate newsletters use (a sized,
		// zero-border 1x1), rather than the "display:none" hidden-image pattern
		// that open-scanners specifically flag.
		Tracker:       "<img src='" + trackStr + "' alt='' width='1' height='1' style='border:0;width:1px;height:1px' />",
		From:          fn,
		RId:           rid,
	}, nil
}

// phishingURLs builds the recipient-facing phishing URL and its tracking-pixel
// URL from an already-templated base URL, applying the same recipient-encoding
// rules used in a live send: encrypted lure parameters for AiTM, a signed path
// token when path tokens are enabled, or the legacy recipient query parameter.
func phishingURLs(templateURL, rid string, isAiTM bool, encKey string) (phish, tracking string) {
	phishURL, _ := url.Parse(templateURL)
	trackingURL, _ := url.Parse(templateURL)
	if isAiTM {
		// AiTM (Evilginx): the base URL is the Evilginx lure. Carry the recipient
		// in encrypted lure parameters that Evilginx decodes with the shared key.
		q := url.Values{}
		q.Set(RecipientParameter, rid)
		evilginx.AddPhishUrlParams(phishURL, q, encKey)
		trackingURL = phishURL
	} else if phishurl.Enabled() {
		// Carry the recipient in a signed token in the path (stage 0), under the
		// configured prefix, leaving no recognizable recipient query parameter.
		token := phishurl.Default.Encode(phishurl.Token{RID: rid, Stage: 0})
		phishURL.Path = path.Join(phishURL.Path, phishurl.Default.LinkPath(token))
		trackingURL.Path = path.Join(phishURL.Path, config.TrackPath)
	} else {
		q := phishURL.Query()
		q.Set(RecipientParameter, rid)
		phishURL.RawQuery = q.Encode()

		trackingURL.Path = path.Join(trackingURL.Path, config.TrackPath)
		trackingURL.RawQuery = q.Encode()
	}
	return phishURL.String(), trackingURL.String()
}

// PhishingURLForRecipient returns the recipient-facing phishing URL exactly as
// embedded in the sent email ({{.URL}}), for a campaign with the given base URL
// and AiTM settings. It is used to show the per-recipient link in the results
// view without re-sending.
func PhishingURLForRecipient(baseURL string, isAiTM bool, encKey, rid string, r BaseRecipient) (string, error) {
	templateURL, err := ExecuteTemplate(baseURL, r)
	if err != nil {
		return "", err
	}
	phish, _ := phishingURLs(templateURL, rid, isAiTM, encKey)
	return phish, nil
}

// ExecuteTemplate creates a templated string based on the provided
// template body and data.
func ExecuteTemplate(text string, data interface{}) (string, error) {
	buff := bytes.Buffer{}
	tmpl, err := template.New("template").Parse(text)
	if err != nil {
		return buff.String(), err
	}
	err = tmpl.Execute(&buff, data)
	return buff.String(), err
}

// ValidationContext is used for validating templates and pages
type ValidationContext struct {
	FromAddress string
	BaseURL     string
}

func (vc ValidationContext) getFromAddress() string {
	return vc.FromAddress
}

func (vc ValidationContext) getBaseURL() string {
	return vc.BaseURL
}

func (vc ValidationContext) isAiTM() bool { return false }

func (vc ValidationContext) getEncryptionKey() string { return "" }

// ValidateTemplate ensures that the provided text in the page or template
// uses the supported template variables correctly.
func ValidateTemplate(text string) error {
	vc := ValidationContext{
		FromAddress: "foo@bar.com",
		BaseURL:     "http://example.com",
	}
	td := Result{
		BaseRecipient: BaseRecipient{
			Email:     "foo@bar.com",
			FirstName: "Foo",
			LastName:  "Bar",
			Position:  "Test",
		},
		RId: "123456",
	}
	ptx, err := NewPhishingTemplateContext(vc, td.BaseRecipient, td.RId)
	if err != nil {
		return err
	}
	_, err = ExecuteTemplate(text, ptx)
	if err != nil {
		return err
	}
	return nil
}

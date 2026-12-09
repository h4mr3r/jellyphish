// Package scenario models a multi-stage landing flow: instead of a single
// landing page, a campaign can present an ordered sequence of stages, each with
// its own URI path and HTML, so a simulation can mimic a real multi-step website
// (for example sign-in -> verify identity -> multi-factor -> done).
//
// The routing decision — serve a stage, advance to the next, finish, or reject —
// is expressed here as a pure state machine so it can be tested without an HTTP
// server or a database. The phishing server maps a decoded token's stage index
// and the request method onto an Outcome.
package scenario

import (
	"regexp"
	"strings"
)

// Rule is an optional branching rule evaluated when a stage is submitted (POST).
// If a stage has no rules it behaves linearly (advance to the next stage). When
// rules are present they are evaluated in order and the first match decides the
// outcome; if none match, the flow falls back to the linear default.
type Rule struct {
	// Field is the submitted form field to test.
	Field string
	// Op is the comparison: "empty", "notempty", "equals", "contains", "regex".
	Op string
	// Value is the comparison operand (for equals/contains/regex).
	Value string
	// Action is what to do on a match: "advance", "reprompt", or "finish".
	Action string
	// Target is the stage index to advance to (for Action "advance"). A target
	// past the last stage finishes to the redirect URL.
	Target int
	// Message is an optional error banner shown on "reprompt".
	Message string
}

// Stage is one step of a landing flow.
type Stage struct {
	// Name is a human label shown in the builder UI.
	Name string
	// Slug is the decorative path segment for this stage (e.g. "sign-in").
	// It makes the URL look like a real site; the authoritative stage index
	// travels in the signed token, not the slug, so rewriting the slug cannot
	// change behavior.
	Slug string
	// HTML is the rendered content for this stage.
	HTML string
	// CaptureCredentials and CapturePasswords control form field capture for
	// this stage, mirroring the single-page Page options.
	CaptureCredentials bool
	CapturePasswords   bool
	// CheckUserActivity injects the interaction beacon on this stage.
	CheckUserActivity bool
	// Rules are optional branching rules; empty means linear behavior.
	Rules []Rule
}

// Scenario is an ordered set of stages plus the URL to send the recipient to
// after the final stage.
type Scenario struct {
	Stages      []Stage
	RedirectURL string
}

// OutcomeKind enumerates what the phishing server should do for a request.
type OutcomeKind int

const (
	// NotFound means the stage index is invalid; serve a benign response.
	NotFound OutcomeKind = iota
	// ServeStage means render the stage at Index.
	ServeStage
	// Advance means the recipient completed a stage; issue a link/redirect to
	// the stage at Index (a fresh, signed token for that stage).
	Advance
	// Finish means the recipient completed the final stage; redirect to
	// RedirectURL.
	Finish
	// Reprompt means re-serve the current stage (optionally with Message),
	// e.g. after a rule rejects the submitted input.
	Reprompt
)

// Outcome is the result of the state machine.
type Outcome struct {
	Kind        OutcomeKind
	Index       int
	RedirectURL string
	Message     string
}

// Valid reports whether the scenario is well-formed.
func (s Scenario) Valid() bool {
	return len(s.Stages) > 0
}

// Last returns the index of the final stage.
func (s Scenario) Last() int {
	return len(s.Stages) - 1
}

// Next computes the outcome for a request at the given stage index and HTTP
// method. A GET (or any non-advancing method) renders the current stage; a POST
// completes the current stage and either advances to the next stage or, if this
// was the last stage, finishes to the redirect URL. An out-of-range stage yields
// NotFound so scanners probing arbitrary indices see nothing.
func (s Scenario) Next(stage int, method string) Outcome {
	if !s.Valid() || stage < 0 || stage > s.Last() {
		return Outcome{Kind: NotFound}
	}
	if method == "POST" {
		if stage < s.Last() {
			return Outcome{Kind: Advance, Index: stage + 1}
		}
		return Outcome{Kind: Finish, RedirectURL: s.RedirectURL}
	}
	return Outcome{Kind: ServeStage, Index: stage}
}

// NextForm is like Next but consults the current stage's branching rules on a
// POST, using getField to read submitted form values. A stage with no rules
// behaves exactly like Next (linear). Rules are evaluated in order; the first
// match decides the outcome, and if none match the linear default applies.
func (s Scenario) NextForm(stage int, method string, getField func(field string) string) Outcome {
	if method != "POST" {
		return s.Next(stage, method)
	}
	if !s.Valid() || stage < 0 || stage > s.Last() {
		return Outcome{Kind: NotFound}
	}
	for _, rule := range s.Stages[stage].Rules {
		if rule.matches(getField) {
			return rule.outcome(s, stage)
		}
	}
	return s.Next(stage, method)
}

// matches reports whether the rule's condition holds for the submitted form.
func (r Rule) matches(getField func(field string) string) bool {
	v := getField(r.Field)
	switch strings.ToLower(strings.TrimSpace(r.Op)) {
	case "empty":
		return strings.TrimSpace(v) == ""
	case "notempty":
		return strings.TrimSpace(v) != ""
	case "equals":
		return v == r.Value
	case "contains":
		return strings.Contains(strings.ToLower(v), strings.ToLower(r.Value))
	case "regex":
		re, err := regexp.Compile(r.Value)
		return err == nil && re.MatchString(v)
	default:
		return false
	}
}

// outcome maps a matched rule to a routing outcome.
func (r Rule) outcome(s Scenario, stage int) Outcome {
	switch strings.ToLower(strings.TrimSpace(r.Action)) {
	case "reprompt":
		return Outcome{Kind: Reprompt, Index: stage, Message: r.Message}
	case "finish":
		return Outcome{Kind: Finish, RedirectURL: s.RedirectURL}
	case "advance":
		target := r.Target
		if target < 0 {
			target = stage + 1
		}
		if target > s.Last() {
			return Outcome{Kind: Finish, RedirectURL: s.RedirectURL}
		}
		return Outcome{Kind: Advance, Index: target}
	default:
		// Unknown action: fall back to the linear default.
		return s.Next(stage, "POST")
	}
}

// StageAt returns the stage at index i and whether it exists.
func (s Scenario) StageAt(i int) (Stage, bool) {
	if i < 0 || i >= len(s.Stages) {
		return Stage{}, false
	}
	return s.Stages[i], true
}

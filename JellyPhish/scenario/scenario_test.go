package scenario

import "testing"

func threeStage() Scenario {
	return Scenario{
		Stages: []Stage{
			{Name: "Sign in", Slug: "sign-in"},
			{Name: "Verify", Slug: "verify"},
			{Name: "MFA", Slug: "secure"},
		},
		RedirectURL: "https://real.example.com/",
	}
}

func TestGetServesStage(t *testing.T) {
	s := threeStage()
	o := s.Next(1, "GET")
	if o.Kind != ServeStage || o.Index != 1 {
		t.Fatalf("GET stage 1 => %+v, want ServeStage index 1", o)
	}
}

func TestPostAdvancesThroughStages(t *testing.T) {
	s := threeStage()
	if o := s.Next(0, "POST"); o.Kind != Advance || o.Index != 1 {
		t.Fatalf("POST stage 0 => %+v, want Advance to 1", o)
	}
	if o := s.Next(1, "POST"); o.Kind != Advance || o.Index != 2 {
		t.Fatalf("POST stage 1 => %+v, want Advance to 2", o)
	}
}

func TestPostFinalStageFinishes(t *testing.T) {
	s := threeStage()
	o := s.Next(2, "POST")
	if o.Kind != Finish || o.RedirectURL != "https://real.example.com/" {
		t.Fatalf("POST last stage => %+v, want Finish with redirect", o)
	}
}

func TestOutOfRangeIsNotFound(t *testing.T) {
	s := threeStage()
	for _, idx := range []int{-1, 3, 99} {
		if o := s.Next(idx, "GET"); o.Kind != NotFound {
			t.Fatalf("stage %d => %+v, want NotFound", idx, o)
		}
	}
}

func TestEmptyScenarioIsInvalid(t *testing.T) {
	var s Scenario
	if s.Valid() {
		t.Fatal("empty scenario must be invalid")
	}
	if o := s.Next(0, "GET"); o.Kind != NotFound {
		t.Fatalf("empty scenario Next => %+v, want NotFound", o)
	}
}

func getter(vals map[string]string) func(string) string {
	return func(f string) string { return vals[f] }
}

func TestNextFormNoRulesIsLinear(t *testing.T) {
	s := threeStage()
	// GET behaves like Next.
	if o := s.NextForm(1, "GET", getter(nil)); o.Kind != ServeStage {
		t.Fatalf("GET => %+v, want ServeStage", o)
	}
	// POST with no rules advances linearly.
	if o := s.NextForm(0, "POST", getter(nil)); o.Kind != Advance || o.Index != 1 {
		t.Fatalf("POST no rules => %+v, want Advance to 1", o)
	}
}

func TestRepromptOnEmptyField(t *testing.T) {
	s := threeStage()
	s.Stages[1].Rules = []Rule{
		{Field: "password", Op: "empty", Action: "reprompt", Message: "Incorrect password, try again."},
	}
	// Empty password -> reprompt the same stage with the message.
	o := s.NextForm(1, "POST", getter(map[string]string{"password": ""}))
	if o.Kind != Reprompt || o.Index != 1 || o.Message == "" {
		t.Fatalf("empty password => %+v, want Reprompt at 1 with message", o)
	}
	// Non-empty password -> no rule matches -> linear advance.
	o = s.NextForm(1, "POST", getter(map[string]string{"password": "hunter2"}))
	if o.Kind != Advance || o.Index != 2 {
		t.Fatalf("filled password => %+v, want linear Advance to 2", o)
	}
}

func TestConditionalRouteByInput(t *testing.T) {
	s := threeStage()
	// On stage 0: corp emails go to MFA (stage 2), others finish early.
	s.Stages[0].Rules = []Rule{
		{Field: "email", Op: "contains", Value: "@corp.com", Action: "advance", Target: 2},
		{Field: "email", Op: "notempty", Action: "finish"},
	}
	if o := s.NextForm(0, "POST", getter(map[string]string{"email": "ceo@corp.com"})); o.Kind != Advance || o.Index != 2 {
		t.Fatalf("corp email => %+v, want Advance to 2", o)
	}
	if o := s.NextForm(0, "POST", getter(map[string]string{"email": "x@gmail.com"})); o.Kind != Finish {
		t.Fatalf("other email => %+v, want Finish", o)
	}
}

func TestAdvanceTargetPastLastFinishes(t *testing.T) {
	s := threeStage()
	s.Stages[0].Rules = []Rule{{Field: "x", Op: "notempty", Action: "advance", Target: 99}}
	if o := s.NextForm(0, "POST", getter(map[string]string{"x": "y"})); o.Kind != Finish {
		t.Fatalf("advance past last => %+v, want Finish", o)
	}
}

func TestRegexAndEqualsOps(t *testing.T) {
	s := threeStage()
	s.Stages[1].Rules = []Rule{
		{Field: "code", Op: "regex", Value: `^\d{6}$`, Action: "advance", Target: 2},
	}
	if o := s.NextForm(1, "POST", getter(map[string]string{"code": "123456"})); o.Kind != Advance {
		t.Fatalf("valid code => %+v, want Advance", o)
	}
	if o := s.NextForm(1, "POST", getter(map[string]string{"code": "abc"})); o.Kind != Advance || o.Index != 2 {
		// no rule match -> linear advance (1 -> 2)
		t.Fatalf("invalid code => %+v, want linear Advance to 2", o)
	}
}

func TestSingleStageBehavesLikeClassicPage(t *testing.T) {
	s := Scenario{Stages: []Stage{{Name: "Login"}}, RedirectURL: "https://x.example/"}
	if o := s.Next(0, "GET"); o.Kind != ServeStage {
		t.Fatalf("single-stage GET => %+v, want ServeStage", o)
	}
	if o := s.Next(0, "POST"); o.Kind != Finish {
		t.Fatalf("single-stage POST => %+v, want Finish", o)
	}
}

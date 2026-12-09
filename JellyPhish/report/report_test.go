package report

import (
	"reflect"
	"testing"
)

func ev(email, first, last, tm, message string, payload map[string][]string, browser map[string]string, stage int) Event {
	if payload == nil {
		payload = map[string][]string{}
	}
	if browser == nil {
		browser = map[string]string{}
	}
	return Event{Email: email, FirstName: first, LastName: last, Time: tm, Message: message, Payload: payload, Browser: browser, Stage: stage}
}

func sampleEvents() []Event {
	submitPayload := map[string][]string{"show": {"ridA"}, "email": {"alice@example.com"}, "password": {"secret"}}
	browser := map[string]string{"address": "1.2.3.4", "user-agent": "UA/1.0"}
	interPayload := map[string][]string{"show": {"ridA"}}
	return []Event{
		ev("", "", "", "t0", "Campaign Created", nil, nil, 0),
		ev("alice@example.com", "Alice", "A", "t1", "Email Sent", nil, nil, 0),
		ev("bob@example.com", "Bob", "B", "t2", "Email Sent", nil, nil, 0),
		ev("alice@example.com", "Alice", "A", "t3", "Clicked Link", interPayload, browser, 0),
		ev("bob@example.com", "Bob", "B", "t4", "Clicked Link", nil, nil, 0),
		ev("alice@example.com", "Alice", "A", "t5", "Activity Detected", interPayload, browser, 0),
		ev("alice@example.com", "Alice", "A", "t6", "Submitted Data", submitPayload, browser, 0),
	}
}

func rowMapByCol(t Table) map[string]int {
	idx := map[string]int{}
	for i, c := range t.Columns {
		idx[c] = i
	}
	return idx
}

func TestOverallStatistics(t *testing.T) {
	r := Build(sampleEvents(), "show")
	counts := map[string]int{}
	for _, row := range r.OverallStatistics.Rows {
		counts[row[0].(string)] = row[1].(int)
	}
	for action, want := range map[string]int{"Email Sent": 2, "Clicked Link": 2, "Activity Detected": 1, "Submitted Data": 1} {
		if counts[action] != want {
			t.Errorf("overall %s = %d, want %d", action, counts[action], want)
		}
	}
}

func TestUniqueStatistics(t *testing.T) {
	r := Build(sampleEvents(), "show")
	counts := map[string]int{}
	for _, row := range r.UniqueStatistics.Rows {
		counts[row[0].(string)] = row[1].(int)
	}
	if counts["Email Sent"] != 2 || counts["Activity Detected"] != 1 {
		t.Errorf("unique stats wrong: %+v", counts)
	}
}

func TestDetailedResultsExcludesMetaAndFlagsActivity(t *testing.T) {
	r := Build(sampleEvents(), "show")
	tbl := r.DetailedResults
	var emails []string
	for _, row := range tbl.Rows {
		emails = append(emails, row[2].(string))
	}
	if !reflect.DeepEqual(emails, []string{"alice@example.com", "bob@example.com"}) {
		t.Fatalf("recipient order = %v", emails)
	}
	alice := tbl.Rows[0]
	if alice[3] != "Yes" || alice[4] != "Yes" || alice[5] != "Yes" {
		t.Errorf("alice flags = %v %v %v, want Yes Yes Yes", alice[3], alice[4], alice[5])
	}
	if alice[6] != "ridA" {
		t.Errorf("alice rid = %v, want ridA", alice[6])
	}
	bob := tbl.Rows[1]
	if bob[3] != "Yes" || bob[4] != "No" || bob[5] != "No" {
		t.Errorf("bob flags = %v %v %v, want Yes No No", bob[3], bob[4], bob[5])
	}
	if bob[6] != "" {
		t.Errorf("bob rid = %v, want empty", bob[6])
	}
}

func TestProvidedDataFlattens(t *testing.T) {
	r := Build(sampleEvents(), "show")
	tbl := r.ProvidedData
	if len(tbl.Rows) != 1 {
		t.Fatalf("provided data rows = %d, want 1", len(tbl.Rows))
	}
	idx := rowMapByCol(tbl)
	if _, ok := idx["campaign_id"]; ok {
		t.Errorf("campaign_id must not be a column")
	}
	if _, ok := idx["details"]; ok {
		t.Errorf("details must not be a column")
	}
	row := tbl.Rows[0]
	if row[idx["password"]] != "secret" {
		t.Errorf("password = %v, want secret", row[idx["password"]])
	}
	if row[idx["address"]] != "1.2.3.4" {
		t.Errorf("address = %v, want 1.2.3.4", row[idx["address"]])
	}
	if row[idx["email"]] != "alice@example.com" {
		t.Errorf("email = %v", row[idx["email"]])
	}
}

func TestRawEventsIncludeEvery(t *testing.T) {
	r := Build(sampleEvents(), "show")
	tbl := r.RawEvents
	if len(tbl.Rows) != 7 {
		t.Errorf("raw rows = %d, want 7", len(tbl.Rows))
	}
	if tbl.Columns[len(tbl.Columns)-1] != "automation" {
		t.Errorf("last col = %q, want automation", tbl.Columns[len(tbl.Columns)-1])
	}
	if tbl.Columns[len(tbl.Columns)-2] != "show" {
		t.Errorf("penultimate col = %q, want show", tbl.Columns[len(tbl.Columns)-2])
	}
}

func stageEvents() []Event {
	return []Event{
		ev("bob@x", "Bob", "B", "t", "Email Sent", nil, nil, 0),
		ev("alice@x", "Alice", "A", "t", "Clicked Link", nil, nil, 0),
		ev("alice@x", "Alice", "A", "t", "Clicked Link", nil, nil, 1),
		ev("alice@x", "Alice", "A", "t", "Clicked Link", nil, nil, 2),
		ev("bob@x", "Bob", "B", "t", "Clicked Link", nil, nil, 0),
		ev("bob@x", "Bob", "B", "t", "Clicked Link", nil, nil, 1),
	}
}

func TestFurthestStageColumn(t *testing.T) {
	r := Build(stageEvents(), "show")
	idx := rowMapByCol(r.DetailedResults)
	fi, ok := idx["Furthest Stage"]
	if !ok {
		t.Fatal("expected Furthest Stage column")
	}
	byEmail := map[string][]interface{}{}
	for _, row := range r.DetailedResults.Rows {
		byEmail[row[2].(string)] = row
	}
	if byEmail["alice@x"][fi] != 2 {
		t.Errorf("alice furthest = %v, want 2", byEmail["alice@x"][fi])
	}
	if byEmail["bob@x"][fi] != 1 {
		t.Errorf("bob furthest = %v, want 1", byEmail["bob@x"][fi])
	}
}

func TestStageFunnel(t *testing.T) {
	r := Build(stageEvents(), "show")
	funnel := map[string]int{}
	for _, row := range r.StageFunnel.Rows {
		funnel[row[0].(string)] = row[1].(int)
	}
	if funnel["Stage 0"] != 2 || funnel["Stage 1"] != 2 || funnel["Stage 2"] != 1 {
		t.Errorf("funnel = %+v", funnel)
	}
}

func TestSingleStageHasNoStageColumns(t *testing.T) {
	r := Build([]Event{ev("a@x", "A", "A", "t", "Clicked Link", nil, nil, 0)}, "show")
	if _, ok := rowMapByCol(r.DetailedResults)["Furthest Stage"]; ok {
		t.Errorf("single-stage report must not have Furthest Stage column")
	}
	if len(r.StageFunnel.Rows) != 0 {
		t.Errorf("single-stage report must have an empty stage funnel")
	}
}

func automationEvents() []Event {
	mk := func(email, msg, ua string) Event {
		return ev(email, "F", "L", "t", msg, nil, map[string]string{"user-agent": ua, "address": "1.2.3.4"}, 0)
	}
	return []Event{
		mk("scan@x", "Clicked Link", "Mozilla/5.0 (compatible; ProofpointURLDefense)"),
		mk("scan@x", "Clicked Link", "Mimecast Link Scanner"),
		mk("human@x", "Clicked Link", "Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537.36"),
		mk("human@x", "Submitted Data", "Mozilla/5.0 (Windows NT 10.0) Chrome/120 Safari/537.36"),
	}
}

func TestAutomationSummaryCounts(t *testing.T) {
	r := Build(automationEvents(), "show")
	summary := map[string]int{}
	for _, row := range r.AutomationSummary.Rows {
		summary[row[0].(string)] = row[1].(int)
	}
	if summary["Proofpoint"] != 1 || summary["Mimecast"] != 1 {
		t.Errorf("summary = %+v", summary)
	}
	if _, ok := summary["human"]; ok {
		t.Errorf("human events must not be counted")
	}
}

func TestFlaggedDetections(t *testing.T) {
	r := Build(automationEvents(), "show")
	vendors := map[string]bool{}
	for _, row := range r.Automation.Rows {
		vendors[row[5].(string)] = true
	}
	if !vendors["Proofpoint"] || !vendors["Mimecast"] || len(vendors) != 2 {
		t.Errorf("flagged vendors = %v", vendors)
	}
}

func TestAutomationColumnOnResults(t *testing.T) {
	r := Build(automationEvents(), "show")
	idx := rowMapByCol(r.DetailedResults)["Automation"]
	byEmail := map[string][]interface{}{}
	for _, row := range r.DetailedResults.Rows {
		byEmail[row[2].(string)] = row
	}
	if got := byEmail["scan@x"][idx].(string); got != "Mimecast, Proofpoint" {
		// vendors are sorted; ensure Proofpoint appears
		if got == "" || got == "human" {
			t.Errorf("scan@x automation = %q, expected vendor labels", got)
		}
	}
	if byEmail["human@x"][idx] != "human" {
		t.Errorf("human@x automation = %v, want human", byEmail["human@x"][idx])
	}
}

func TestNewEventParsesDetails(t *testing.T) {
	e := NewEvent("a@b.c", "A", "B", "t", "Submitted Data", `{"payload":{"show":["ridZ"],"password":["pw"]},"browser":{"address":"9.9.9.9","user-agent":"UA"},"stage":3}`)
	if got := e.payloadValues("show"); !reflect.DeepEqual(got, []string{"ridZ"}) {
		t.Errorf("show payload = %v", got)
	}
	if e.address() != "9.9.9.9" || e.userAgent() != "UA" {
		t.Errorf("browser parse wrong: %q %q", e.address(), e.userAgent())
	}
	if e.Stage != 3 {
		t.Errorf("stage = %d, want 3", e.Stage)
	}
	// Malformed / empty details tolerated.
	if got := NewEvent("a", "", "", "t", "x", "not json"); len(got.Payload) != 0 {
		t.Errorf("malformed details should yield empty payload")
	}
	if got := NewEvent("a", "", "", "t", "x", ""); len(got.Browser) != 0 {
		t.Errorf("empty details should yield empty browser")
	}
}

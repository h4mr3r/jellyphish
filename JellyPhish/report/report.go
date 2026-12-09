// Package report builds a JellyPhish campaign report — statistics, per-recipient
// results, submitted data, raw events, an automation breakdown, and (for multi-
// stage pages) a stage funnel — and writes it as a styled XLSX. It is the in-app
// Go port of the standalone JellyReporter Python tool, reading campaign events
// directly instead of a CSV round-trip, and preserving the same tables and the
// "Activity Detected" interaction action so existing report consumers are
// unaffected.
package report

import (
	"encoding/json"
	"sort"
	"strconv"
	"strings"

	"github.com/gophish/gophish/scannerid"
)

// Actions are the canonical campaign actions in funnel order. "Activity Detected"
// is JellyPhish's human-interaction beacon event, between click and submit.
var Actions = []string{"Email Sent", "Clicked Link", "Activity Detected", "Submitted Data"}

// resultFlags are the actions surfaced as per-recipient Yes/No columns.
var resultFlags = []string{"Clicked Link", "Activity Detected", "Submitted Data"}

// metaMessages are bookkeeping events, not recipient activity.
var metaMessages = map[string]bool{"Campaign Created": true, "Campaign Started": true}

// Event is a single campaign timeline event for one recipient, with details
// already parsed into payload/browser/stage.
type Event struct {
	Email     string
	FirstName string
	LastName  string
	Time      string
	Message   string
	Payload   map[string][]string
	Browser   map[string]string
	Stage     int
}

// NewEvent builds an Event from the base fields and JellyPhish's details JSON
// (`{"payload":{...},"browser":{...},"stage":n}`). A malformed or empty details
// string yields an event with empty payload/browser and stage 0.
func NewEvent(email, firstName, lastName, tm, message, detailsJSON string) Event {
	e := Event{
		Email: email, FirstName: firstName, LastName: lastName, Time: tm, Message: message,
		Payload: map[string][]string{}, Browser: map[string]string{},
	}
	if strings.TrimSpace(detailsJSON) == "" {
		return e
	}
	var raw struct {
		Payload map[string]json.RawMessage `json:"payload"`
		Browser map[string]string          `json:"browser"`
		Stage   int                        `json:"stage"`
	}
	if err := json.Unmarshal([]byte(detailsJSON), &raw); err != nil {
		return e
	}
	e.Stage = raw.Stage
	for k, v := range raw.Browser {
		e.Browser[k] = v
	}
	for k, rm := range raw.Payload {
		e.Payload[k] = decodePayloadValue(rm)
	}
	return e
}

// decodePayloadValue accepts a payload value that JellyPhish stores as a list of
// strings, tolerating a bare scalar (string or number) as a single-element list.
func decodePayloadValue(rm json.RawMessage) []string {
	var list []string
	if err := json.Unmarshal(rm, &list); err == nil {
		return list
	}
	var s string
	if err := json.Unmarshal(rm, &s); err == nil {
		return []string{s}
	}
	var num json.Number
	if err := json.Unmarshal(rm, &num); err == nil {
		return []string{num.String()}
	}
	return nil
}

func (e Event) payloadValues(key string) []string { return e.Payload[key] }
func (e Event) address() string                   { return e.Browser["address"] }
func (e Event) userAgent() string                 { return e.Browser["user-agent"] }

// Table is a named table destined for one region of an XLSX sheet.
type Table struct {
	Name    string
	Columns []string
	Rows    [][]interface{}
}

// Report is the full set of tables produced from a campaign's events.
type Report struct {
	OverallStatistics Table
	UniqueStatistics  Table
	DetailedResults   Table
	ProvidedData      Table
	RawEvents         Table
	StageFunnel       Table
	Automation        Table
	AutomationSummary Table
}

// Build assembles every report table from the campaign events. ridKey is the
// recipient-parameter name whose payload values are surfaced ("rid" on stock
// GoPhish, "show" on JellyPhish). A multi-stage campaign adds a per-recipient
// "Furthest Stage" column and a stage funnel.
func Build(events []Event, ridKey string) Report {
	multistage := false
	for _, e := range events {
		if e.Stage > 0 {
			multistage = true
			break
		}
	}
	automation, automationSummary := automationTables(events)
	stageFunnel := Table{Name: "Stage-Funnel"}
	if multistage {
		stageFunnel = stageFunnelTable(events)
	}
	return Report{
		OverallStatistics: overallStatistics(events),
		UniqueStatistics:  uniqueStatistics(events),
		DetailedResults:   detailedResults(events, ridKey, multistage),
		ProvidedData:      providedData(events),
		RawEvents:         rawEvents(events, ridKey),
		StageFunnel:       stageFunnel,
		Automation:        automation,
		AutomationSummary: automationSummary,
	}
}

func overallStatistics(events []Event) Table {
	rows := make([][]interface{}, 0, len(Actions))
	for _, action := range Actions {
		n := 0
		for _, e := range events {
			if e.Message == action {
				n++
			}
		}
		rows = append(rows, []interface{}{action, n})
	}
	return Table{"Overall-Statistics", []string{"Action", "Count"}, rows}
}

func uniqueStatistics(events []Event) Table {
	rows := make([][]interface{}, 0, len(Actions))
	for _, action := range Actions {
		emails := map[string]bool{}
		for _, e := range events {
			if e.Message == action {
				emails[e.Email] = true
			}
		}
		rows = append(rows, []interface{}{action, len(emails)})
	}
	return Table{"Unique-Statistics", []string{"Action", "Unique Count"}, rows}
}

// vendorsForEmail maps each recipient to the sorted set of automation vendors
// seen on their non-meta events.
func vendorsForEmail(events []Event) map[string][]string {
	sets := map[string]map[string]bool{}
	for _, e := range events {
		if metaMessages[e.Message] {
			continue
		}
		det := scannerid.Classify(e.userAgent())
		if det.Automated {
			if sets[e.Email] == nil {
				sets[e.Email] = map[string]bool{}
			}
			sets[e.Email][det.Vendor] = true
		}
	}
	out := map[string][]string{}
	for email, set := range sets {
		vendors := make([]string, 0, len(set))
		for v := range set {
			vendors = append(vendors, v)
		}
		sort.Strings(vendors)
		out[email] = vendors
	}
	return out
}

func automationTables(events []Event) (flagged Table, summary Table) {
	rows := [][]interface{}{}
	counts := map[string]int{}
	for _, e := range events {
		if metaMessages[e.Message] {
			continue
		}
		det := scannerid.Classify(e.userAgent())
		if !det.Automated {
			continue
		}
		rows = append(rows, []interface{}{e.Email, e.Time, e.Message, e.address(), e.userAgent(), det.Vendor, det.Reason})
		counts[det.Vendor]++
	}
	flagged = Table{
		"Automated-Detections",
		[]string{"email", "time", "action", "address", "user-agent", "vendor", "reason"},
		rows,
	}

	type vc struct {
		vendor string
		count  int
	}
	ordered := make([]vc, 0, len(counts))
	for v, c := range counts {
		ordered = append(ordered, vc{v, c})
	}
	// Sort by descending count, then vendor name — matching the Python order.
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].count != ordered[j].count {
			return ordered[i].count > ordered[j].count
		}
		return ordered[i].vendor < ordered[j].vendor
	})
	sumRows := make([][]interface{}, 0, len(ordered))
	for _, o := range ordered {
		sumRows = append(sumRows, []interface{}{o.vendor, o.count})
	}
	summary = Table{"Automation-Summary", []string{"Vendor / tool", "Events"}, sumRows}
	return flagged, summary
}

func furthestStageByEmail(events []Event) map[string]int {
	furthest := map[string]int{}
	for _, e := range events {
		if metaMessages[e.Message] {
			continue
		}
		if cur, ok := furthest[e.Email]; !ok || e.Stage > cur {
			furthest[e.Email] = e.Stage
		}
	}
	return furthest
}

func stageFunnelTable(events []Event) Table {
	furthest := furthestStageByEmail(events)
	maxStage := 0
	for _, f := range furthest {
		if f > maxStage {
			maxStage = f
		}
	}
	rows := make([][]interface{}, 0, maxStage+1)
	for stage := 0; stage <= maxStage; stage++ {
		reached := 0
		for _, f := range furthest {
			if f >= stage {
				reached++
			}
		}
		rows = append(rows, []interface{}{"Stage " + strconv.Itoa(stage), reached})
	}
	return Table{"Stage-Funnel", []string{"Stage", "Reached (unique recipients)"}, rows}
}

func detailedResults(events []Event, ridKey string, multistage bool) Table {
	order := []string{}
	byEmail := map[string][]Event{}
	for _, e := range events {
		if metaMessages[e.Message] {
			continue
		}
		if _, ok := byEmail[e.Email]; !ok {
			order = append(order, e.Email)
		}
		byEmail[e.Email] = append(byEmail[e.Email], e)
	}

	vendorsByEmail := vendorsForEmail(events)
	columns := []string{"first_name", "last_name", "email"}
	columns = append(columns, resultFlags...)
	columns = append(columns, ridKey)
	if multistage {
		columns = append(columns, "Furthest Stage")
	}
	columns = append(columns, "Automation")

	rows := make([][]interface{}, 0, len(order))
	for _, email := range order {
		evs := byEmail[email]
		messages := map[string]bool{}
		for _, e := range evs {
			messages[e.Message] = true
		}
		ridSet := map[string]bool{}
		for _, e := range evs {
			for _, v := range e.payloadValues(ridKey) {
				ridSet[v] = true
			}
		}
		ridValues := make([]string, 0, len(ridSet))
		for v := range ridSet {
			ridValues = append(ridValues, v)
		}
		sort.Strings(ridValues)

		row := []interface{}{evs[0].FirstName, evs[0].LastName, email}
		for _, flag := range resultFlags {
			if messages[flag] {
				row = append(row, "Yes")
			} else {
				row = append(row, "No")
			}
		}
		row = append(row, strings.Join(ridValues, ", "))
		if multistage {
			maxStage := 0
			for _, e := range evs {
				if e.Stage > maxStage {
					maxStage = e.Stage
				}
			}
			row = append(row, maxStage)
		}
		if vendors := vendorsByEmail[email]; len(vendors) > 0 {
			row = append(row, strings.Join(vendors, ", "))
		} else {
			row = append(row, "human")
		}
		rows = append(rows, row)
	}
	return Table{"Detailed-Results", columns, rows}
}

func providedData(events []Event) Table {
	columns := []string{"email", "first_name", "last_name", "time", "message"}
	seen := map[string]bool{}
	for _, c := range columns {
		seen[c] = true
	}
	records := []map[string]string{}
	for _, e := range events {
		if e.Message != "Submitted Data" {
			continue
		}
		rec := map[string]string{
			"email":      e.Email,
			"first_name": e.FirstName,
			"last_name":  e.LastName,
			"time":       e.Time,
			"message":    e.Message,
		}
		// Payload keys, then browser keys, in first-seen order across events.
		for _, k := range sortedKeysStable(e.Payload) {
			rec[k] = strings.Join(e.Payload[k], ", ")
			if !seen[k] {
				columns = append(columns, k)
				seen[k] = true
			}
		}
		for _, k := range sortedKeysStr(e.Browser) {
			rec[k] = e.Browser[k]
			if !seen[k] {
				columns = append(columns, k)
				seen[k] = true
			}
		}
		records = append(records, rec)
	}
	rows := make([][]interface{}, 0, len(records))
	for _, rec := range records {
		row := make([]interface{}, len(columns))
		for i, col := range columns {
			row[i] = rec[col]
		}
		rows = append(rows, row)
	}
	return Table{"Provided-Data", columns, rows}
}

func rawEvents(events []Event, ridKey string) Table {
	columns := []string{"first_name", "last_name", "email", "timestamp", "action", "address", "user-agent", ridKey, "automation"}
	rows := make([][]interface{}, 0, len(events))
	for _, e := range events {
		det := scannerid.Classify(e.userAgent())
		automation := "human"
		if det.Automated {
			automation = det.Vendor
		}
		rows = append(rows, []interface{}{
			e.FirstName, e.LastName, e.Email, e.Time, e.Message,
			e.address(), e.userAgent(), strings.Join(e.payloadValues(ridKey), ", "), automation,
		})
	}
	return Table{"Raw-Data", columns, rows}
}

// sortedKeysStable returns the payload keys in a deterministic order. The Python
// version emits them in first-seen (dict) order; Go maps are unordered, so we
// sort for stable, reproducible output (values are unaffected).
func sortedKeysStable(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysStr(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

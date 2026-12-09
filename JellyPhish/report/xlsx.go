package report

import (
	"archive/zip"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// WriteXLSX writes the report to w as a styled .xlsx workbook (a ZIP of XML
// parts) using only the standard library — no third-party spreadsheet
// dependency. It preserves JellyReporter's layout: Statistics (overall + unique
// + optional stage funnel), Campaign Results (with Yes/No conditional coloring),
// Provided Data, Raw Events, and Automation.
func WriteXLSX(r Report, w io.Writer) error {
	sheets := buildSheets(r)

	zw := zip.NewWriter(w)
	parts := map[string]string{
		"[Content_Types].xml":        contentTypes(len(sheets)),
		"_rels/.rels":                rootRels,
		"xl/workbook.xml":            workbookXML(sheets),
		"xl/_rels/workbook.xml.rels": workbookRels(len(sheets)),
		"xl/styles.xml":              stylesXML,
	}
	for i, s := range sheets {
		parts[fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1)] = s.xml()
	}
	for name, body := range parts {
		fw, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(fw, body); err != nil {
			return err
		}
	}
	return zw.Close()
}

// cellXfs style indices, matching stylesXML below.
const (
	styleDefault = 0
	styleHeader  = 1
	styleWhite   = 2
	styleGrey    = 3
	styleYes     = 4 // red
	styleNo      = 5 // green
)

var headerRename = map[string]string{
	"first_name": "First Name",
	"last_name":  "Last Name",
	"email":      "Email",
	"timestamp":  "Timestamp",
	"time":       "Time",
	"action":     "Action",
	"address":    "IP Address",
	"user-agent": "User Agent",
	"message":    "Message",
}

type xcell struct {
	text  string
	num   float64
	isNum bool
	style int
}

type sheet struct {
	name string
	// cells[row][col] with 1-based row/col.
	cells   map[int]map[int]xcell
	maxRow  int
	maxCol  int
	flagCol map[int]bool // 1-based columns that use Yes/No conditional coloring
}

func newSheet(name string) *sheet {
	return &sheet{name: name, cells: map[int]map[int]xcell{}, flagCol: map[int]bool{}}
}

func (s *sheet) set(row, col int, c xcell) {
	if s.cells[row] == nil {
		s.cells[row] = map[int]xcell{}
	}
	s.cells[row][col] = c
	if row > s.maxRow {
		s.maxRow = row
	}
	if col > s.maxCol {
		s.maxCol = col
	}
}

// place writes a table's header and rows starting at startRow (1-based). When
// conditional is true, cells in the result-flag columns are colored red for
// "Yes" and green for "No" instead of the row-stripe fill.
func (s *sheet) place(t Table, startRow int, conditional bool) {
	flagIdx := map[int]bool{}
	if conditional {
		for i, col := range t.Columns {
			for _, f := range resultFlags {
				if col == f {
					flagIdx[i] = true // 0-based column index in the row
				}
			}
		}
	}
	for c, header := range t.Columns {
		name := header
		if renamed, ok := headerRename[header]; ok {
			name = renamed
		}
		s.set(startRow, c+1, xcell{text: name, style: styleHeader})
	}
	for i, row := range t.Rows {
		r := startRow + 1 + i
		rowStyle := styleWhite
		if r%2 == 0 {
			rowStyle = styleGrey
		}
		for c, val := range row {
			cell := valueCell(val)
			cell.style = rowStyle
			if flagIdx[c] {
				if cell.text == "Yes" {
					cell.style = styleYes
				} else {
					cell.style = styleNo
				}
			}
			s.set(r, c+1, cell)
		}
	}
}

func valueCell(v interface{}) xcell {
	switch t := v.(type) {
	case int:
		return xcell{num: float64(t), isNum: true}
	case int64:
		return xcell{num: float64(t), isNum: true}
	case float64:
		return xcell{num: t, isNum: true}
	case string:
		return xcell{text: t}
	default:
		return xcell{text: fmt.Sprint(v)}
	}
}

func buildSheets(r Report) []*sheet {
	var sheets []*sheet

	stats := newSheet("Statistics")
	stats.place(r.OverallStatistics, 1, false)
	stats.place(r.UniqueStatistics, 8, false)
	if len(r.StageFunnel.Rows) > 0 {
		stats.place(r.StageFunnel, 15, false)
	}
	sheets = append(sheets, stats)

	results := newSheet("Campaign Results")
	results.place(r.DetailedResults, 1, true)
	sheets = append(sheets, results)

	provided := newSheet("Provided Data")
	provided.place(r.ProvidedData, 1, false)
	sheets = append(sheets, provided)

	raw := newSheet("Raw Events")
	raw.place(r.RawEvents, 1, false)
	sheets = append(sheets, raw)

	automation := newSheet("Automation")
	automation.place(r.AutomationSummary, 1, false)
	if len(r.Automation.Rows) > 0 {
		automation.place(r.Automation, len(r.AutomationSummary.Rows)+4, false)
	}
	sheets = append(sheets, automation)

	return sheets
}

func (s *sheet) xml() string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)
	b.WriteString(s.colsXML())
	b.WriteString(`<sheetData>`)
	for r := 1; r <= s.maxRow; r++ {
		cols := s.cells[r]
		if len(cols) == 0 {
			continue
		}
		b.WriteString(`<row r="` + strconv.Itoa(r) + `">`)
		for c := 1; c <= s.maxCol; c++ {
			cell, ok := cols[c]
			if !ok {
				continue
			}
			ref := colLetter(c) + strconv.Itoa(r)
			if cell.isNum {
				b.WriteString(`<c r="` + ref + `" s="` + strconv.Itoa(cell.style) + `"><v>` + strconv.FormatFloat(cell.num, 'f', -1, 64) + `</v></c>`)
			} else {
				b.WriteString(`<c r="` + ref + `" s="` + strconv.Itoa(cell.style) + `" t="inlineStr"><is><t xml:space="preserve">` + escapeXML(cell.text) + `</t></is></c>`)
			}
		}
		b.WriteString(`</row>`)
	}
	b.WriteString(`</sheetData></worksheet>`)
	return b.String()
}

// colsXML sets each column's width to its widest cell (cosmetic parity with the
// Python writer's auto-width).
func (s *sheet) colsXML() string {
	if s.maxCol == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<cols>`)
	for c := 1; c <= s.maxCol; c++ {
		width := 8
		for r := 1; r <= s.maxRow; r++ {
			if cell, ok := s.cells[r][c]; ok {
				l := len(cell.text)
				if cell.isNum {
					l = len(strconv.FormatFloat(cell.num, 'f', -1, 64))
				}
				if l+2 > width {
					width = l + 2
				}
			}
		}
		cs := strconv.Itoa(c)
		b.WriteString(`<col min="` + cs + `" max="` + cs + `" width="` + strconv.Itoa(width) + `" customWidth="1"/>`)
	}
	b.WriteString(`</cols>`)
	return b.String()
}

func colLetter(col int) string {
	name := ""
	for col > 0 {
		col--
		name = string(rune('A'+col%26)) + name
		col /= 26
	}
	return name
}

func escapeXML(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

func contentTypes(numSheets int) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">`)
	b.WriteString(`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>`)
	b.WriteString(`<Default Extension="xml" ContentType="application/xml"/>`)
	b.WriteString(`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>`)
	b.WriteString(`<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>`)
	for i := 1; i <= numSheets; i++ {
		b.WriteString(`<Override PartName="/xl/worksheets/sheet` + strconv.Itoa(i) + `.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>`)
	}
	b.WriteString(`</Types>`)
	return b.String()
}

const rootRels = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
	`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
	`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
	`</Relationships>`

func workbookXML(sheets []*sheet) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">`)
	b.WriteString(`<sheets>`)
	for i, s := range sheets {
		id := strconv.Itoa(i + 1)
		b.WriteString(`<sheet name="` + escapeXML(s.name) + `" sheetId="` + id + `" r:id="rId` + id + `"/>`)
	}
	b.WriteString(`</sheets></workbook>`)
	return b.String()
}

func workbookRels(numSheets int) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	b.WriteString(`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`)
	for i := 1; i <= numSheets; i++ {
		id := strconv.Itoa(i)
		b.WriteString(`<Relationship Id="rId` + id + `" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet` + id + `.xml"/>`)
	}
	// Styles relationship id follows the sheets.
	b.WriteString(`<Relationship Id="rId` + strconv.Itoa(numSheets+1) + `" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>`)
	b.WriteString(`</Relationships>`)
	return b.String()
}

// stylesXML defines the fonts, fills, and cellXfs referenced by the style
// indices above: a bold white header on a near-black fill, alternating row
// fills, and red/green for the Yes/No result flags.
const stylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
	`<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
	`<fonts count="2">` +
	`<font><sz val="10"/><name val="Arial"/></font>` +
	`<font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/></font>` +
	`</fonts>` +
	`<fills count="7">` +
	`<fill><patternFill patternType="none"/></fill>` +
	`<fill><patternFill patternType="gray125"/></fill>` +
	`<fill><patternFill patternType="solid"><fgColor rgb="FF000001"/></patternFill></fill>` +
	`<fill><patternFill patternType="solid"><fgColor rgb="FFFFFFFF"/></patternFill></fill>` +
	`<fill><patternFill patternType="solid"><fgColor rgb="FFD3D3D3"/></patternFill></fill>` +
	`<fill><patternFill patternType="solid"><fgColor rgb="FFFF1919"/></patternFill></fill>` +
	`<fill><patternFill patternType="solid"><fgColor rgb="FF50C878"/></patternFill></fill>` +
	`</fills>` +
	`<borders count="1"><border/></borders>` +
	`<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>` +
	`<cellXfs count="6">` +
	`<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>` +
	`<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>` +
	`<xf numFmtId="0" fontId="0" fillId="3" borderId="0" xfId="0" applyFill="1"/>` +
	`<xf numFmtId="0" fontId="0" fillId="4" borderId="0" xfId="0" applyFill="1"/>` +
	`<xf numFmtId="0" fontId="0" fillId="5" borderId="0" xfId="0" applyFill="1"/>` +
	`<xf numFmtId="0" fontId="0" fillId="6" borderId="0" xfId="0" applyFill="1"/>` +
	`</cellXfs>` +
	`</styleSheet>`

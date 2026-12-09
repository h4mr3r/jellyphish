package report

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
)

// readPart returns the decompressed contents of a named file inside the xlsx zip.
func readPart(t *testing.T, data []byte, name string) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open xlsx as zip: %v", err)
	}
	for _, f := range zr.File {
		if f.Name == name {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open %s: %v", name, err)
			}
			defer rc.Close()
			b, _ := io.ReadAll(rc)
			return string(b)
		}
	}
	t.Fatalf("part %s not found in xlsx", name)
	return ""
}

func TestWriteXLSXStructure(t *testing.T) {
	r := Build(sampleEvents(), "show")
	var buf bytes.Buffer
	if err := WriteXLSX(r, &buf); err != nil {
		t.Fatalf("WriteXLSX: %v", err)
	}
	data := buf.Bytes()

	// Valid zip with the required OOXML parts.
	for _, part := range []string{
		"[Content_Types].xml", "_rels/.rels", "xl/workbook.xml",
		"xl/_rels/workbook.xml.rels", "xl/styles.xml",
		"xl/worksheets/sheet1.xml", "xl/worksheets/sheet5.xml",
	} {
		readPart(t, data, part) // fails the test if missing
	}

	// The workbook names all five sheets.
	wb := readPart(t, data, "xl/workbook.xml")
	for _, name := range []string{"Statistics", "Campaign Results", "Provided Data", "Raw Events", "Automation"} {
		if !strings.Contains(wb, `name="`+name+`"`) {
			t.Errorf("workbook missing sheet %q", name)
		}
	}

	// Statistics sheet carries the action labels and counts.
	stats := readPart(t, data, "xl/worksheets/sheet1.xml")
	for _, want := range []string{"Email Sent", "Clicked Link", "Activity Detected", "Submitted Data"} {
		if !strings.Contains(stats, want) {
			t.Errorf("statistics sheet missing %q", want)
		}
	}

	// Campaign Results sheet carries the recipients and Yes/No flags with the
	// conditional style ids (styleYes=4 red, styleNo=5 green).
	results := readPart(t, data, "xl/worksheets/sheet2.xml")
	if !strings.Contains(results, "alice@example.com") || !strings.Contains(results, "bob@example.com") {
		t.Errorf("results sheet missing recipients")
	}
	if !strings.Contains(results, `s="4"`) || !strings.Contains(results, `s="5"`) {
		t.Errorf("results sheet missing Yes/No conditional styles")
	}
}

func TestWriteXLSXMultiStageAddsFunnel(t *testing.T) {
	r := Build(stageEvents(), "show")
	var buf bytes.Buffer
	if err := WriteXLSX(r, &buf); err != nil {
		t.Fatalf("WriteXLSX: %v", err)
	}
	stats := readPart(t, buf.Bytes(), "xl/worksheets/sheet1.xml")
	if !strings.Contains(stats, "Stage 0") || !strings.Contains(stats, "Reached") {
		t.Errorf("multi-stage statistics sheet missing the stage funnel")
	}
}

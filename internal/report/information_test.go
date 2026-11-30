package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

// A shadow check's finding is information. This pins what that means for a
// user: it is in the JSON, it is not a warning, and the default text does not
// show it.
func TestInformationFindingIsInJSONAndNotShownInDefaultText(t *testing.T) {
	r := Normalize(Input{Findings: []model.Finding{{
		ID: "demo.shadow", Provider: "aws", Resource: "aws_x.y", Severity: model.SeverityInfo,
		Title: "Shadow title", Brief: "Shadow brief.", Next: "Check: nothing.", Notes: []string{"Shadow mode"},
	}}})
	if r.Summary.Warnings != 0 || r.Summary.Blocking != 0 || r.Summary.Informational != 1 {
		t.Fatalf("summary = %+v", r.Summary)
	}
	var text bytes.Buffer
	Render(&text, r, Options{})
	if strings.Contains(text.String(), "Shadow") {
		t.Errorf("default text shows the shadow finding:\n%s", text.String())
	}
	var json bytes.Buffer
	if err := WriteJSON(&json, r.Document(nil)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(json.String(), "demo.shadow") {
		t.Errorf("JSON lacks the shadow finding:\n%s", json.String())
	}
}

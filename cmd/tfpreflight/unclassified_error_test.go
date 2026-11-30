package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/report"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

func unclassifiedOutcome(failures ...string) checkOutcome {
	resource := model.ResourceCoverage{Resource: "aws_vpc.v1", Permissions: model.CheckPartialSimulationUnavailable, Conflicts: model.CheckNotApplicable, Quota: model.CheckNotApplicable}
	return checkOutcome{Report: report.Normalize(report.Input{Coverage: model.Coverage{Resources: []model.ResourceCoverage{resource}, AWSFailures: failures}})}
}

// A run that ends in "AWS returned an unexpected error" must leave the original
// text in the diagnostics even without --debug, and must not change the result.
func TestRenderCheckLogsAnUnrecognisedAWSErrorWithoutDebug(t *testing.T) {
	var out, diagnostics bytes.Buffer
	outcome := unclassifiedOutcome("operation error EC2: DescribeVpcs, StatusCode: 500, api error InternalError in 123456789012")
	if err := renderCheck(&out, &diagnostics, outcome, checkOptions{Format: formatText}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"does not recognise", "InternalError", "<account>"} {
		if !strings.Contains(diagnostics.String(), want) {
			t.Errorf("diagnostics lack %q:\n%s", want, diagnostics.String())
		}
	}
	if strings.Contains(diagnostics.String(), "123456789012") {
		t.Errorf("diagnostics show an account number:\n%s", diagnostics.String())
	}
	if strings.Contains(out.String(), "InternalError") {
		t.Errorf("the result itself shows the raw error:\n%s", out.String())
	}
}

func TestRenderCheckSaysNothingExtraWhenTheErrorIsExplained(t *testing.T) {
	var out, diagnostics bytes.Buffer
	if err := renderCheck(&out, &diagnostics, unclassifiedOutcome("DescribeVpcs: RequestTimeout"), checkOptions{Format: formatText}); err != nil {
		t.Fatal(err)
	}
	if diagnostics.Len() != 0 {
		t.Errorf("diagnostics should be empty:\n%s", diagnostics.String())
	}
}

func TestRenderCheckDoesNotRepeatTheErrorWithDebug(t *testing.T) {
	var out, diagnostics bytes.Buffer
	outcome := unclassifiedOutcome("something nobody has seen before")
	if err := renderCheck(&out, &diagnostics, outcome, checkOptions{Format: formatText, Debug: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(diagnostics.String(), "does not recognise") {
		t.Errorf("--debug already prints everything; the note must not repeat it:\n%s", diagnostics.String())
	}
}

func TestRenderCheckLimitsHowManyErrorsItLogs(t *testing.T) {
	var failures []string
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g"} {
		failures = append(failures, "unknown failure "+name)
	}
	var out, diagnostics bytes.Buffer
	if err := renderCheck(&out, &diagnostics, unclassifiedOutcome(failures...), checkOptions{Format: formatText}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diagnostics.String(), "(and 2 more; run with --debug to see them)") {
		t.Errorf("the extra errors are not counted:\n%s", diagnostics.String())
	}
}

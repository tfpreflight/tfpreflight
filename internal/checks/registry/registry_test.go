package registry

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

// reset empties the registry for one test and restores it afterwards.
func reset(t *testing.T) {
	t.Helper()
	mutex.Lock()
	saved := checks
	checks = map[string]Check{}
	mutex.Unlock()
	t.Cleanup(func() {
		mutex.Lock()
		checks = saved
		mutex.Unlock()
	})
}

func finding(id string, severity model.Severity) model.Finding {
	return model.Finding{ID: id, Resource: "aws_x.y", Severity: severity}
}

func fixed(findings ...model.Finding) func(context.Context, Input) ([]model.Finding, error) {
	return func(context.Context, Input) ([]model.Finding, error) { return findings, nil }
}

func TestNothingRegisteredChangesNothing(t *testing.T) {
	reset(t)
	if out := Run(context.Background(), Input{}); len(out.Findings) != 0 || len(out.Debug) != 0 {
		t.Fatalf("got %+v", out)
	}
}

func TestDefaultModeIsShadowAndShowsAsInformation(t *testing.T) {
	reset(t)
	Register(Check{ID: "demo", Class: 7, Run: fixed(finding("demo.bad", model.SeverityWarning))})
	got := Run(context.Background(), Input{}).Findings
	if len(got) != 1 || got[0].Severity != model.SeverityInfo {
		t.Fatalf("got %+v", got)
	}
	if got[0].Notes[0] != ShadowNote || got[0].Provider != string(model.ProviderAWS) {
		t.Fatalf("notes or provider wrong: %+v", got[0])
	}
}

func TestLiveKeepsWarningAndNeverBlocks(t *testing.T) {
	reset(t)
	Register(Check{ID: "demo", Class: 7, Mode: Live, Run: fixed(
		finding("demo.warn", model.SeverityWarning), finding("demo.error", model.SeverityError))})
	got := Run(context.Background(), Input{}).Findings
	if len(got) != 2 || got[0].Severity != model.SeverityWarning || got[1].Severity != model.SeverityWarning {
		t.Fatalf("got %+v", got)
	}
	if len(got[0].Notes) != 0 {
		t.Fatalf("a live finding should not carry the shadow note: %+v", got[0])
	}
}

func TestChecksRunInIDOrder(t *testing.T) {
	reset(t)
	Register(Check{ID: "b", Class: 1, Run: fixed(finding("b.x", model.SeverityInfo))})
	Register(Check{ID: "a", Class: 1, Run: fixed(finding("a.x", model.SeverityInfo))})
	got := Run(context.Background(), Input{}).Findings
	if len(got) != 2 || got[0].ID != "a.x" || got[1].ID != "b.x" {
		t.Fatalf("got %+v", got)
	}
}

func TestAFailedOrPanickingCheckLeavesOnlyADiagnostic(t *testing.T) {
	reset(t)
	Register(Check{ID: "fails", Class: 1, Run: func(context.Context, Input) ([]model.Finding, error) {
		return []model.Finding{finding("fails.x", model.SeverityWarning)}, errors.New("lookup timed out")
	}})
	Register(Check{ID: "panics", Class: 1, Run: func(context.Context, Input) ([]model.Finding, error) { panic("boom") }})
	Register(Check{ID: "ok", Class: 1, Run: fixed(finding("ok.x", model.SeverityInfo))})
	out := Run(context.Background(), Input{})
	if len(out.Findings) != 1 || out.Findings[0].ID != "ok.x" {
		t.Fatalf("findings = %+v", out.Findings)
	}
	joined := strings.Join(out.Debug, "\n")
	for _, want := range []string{"check fails: could not finish: lookup timed out", "check panics: could not finish: panic: boom"} {
		if !strings.Contains(joined, want) {
			t.Errorf("debug lacks %q: %s", want, joined)
		}
	}
}

func TestFindingIDMustStartWithTheCheckID(t *testing.T) {
	reset(t)
	Register(Check{ID: "mine", Class: 1, Run: fixed(finding("someone-else.x", model.SeverityWarning))})
	out := Run(context.Background(), Input{})
	if len(out.Findings) != 0 || len(out.Debug) != 1 || !strings.Contains(out.Debug[0], "does not start with the check ID") {
		t.Fatalf("got %+v", out)
	}
}

func TestACheckThatNeedsAWSIsSkippedWithoutIt(t *testing.T) {
	reset(t)
	called := false
	Register(Check{ID: "lookup", Class: 1, NeedsAWS: true, Run: func(context.Context, Input) ([]model.Finding, error) {
		called = true
		return nil, nil
	}})
	out := Run(context.Background(), Input{})
	if called || len(out.Debug) != 1 || !strings.Contains(out.Debug[0], "skipped") {
		t.Fatalf("called=%v out=%+v", called, out)
	}
	Run(context.Background(), Input{AWS: &AWSAccess{Region: "us-east-1"}})
	if !called {
		t.Fatal("check was not called when AWS was available")
	}
}

func TestRegisterRefusesMistakes(t *testing.T) {
	reset(t)
	run := fixed()
	for name, c := range map[string]Check{
		"no id":    {Class: 1, Run: run},
		"no run":   {ID: "x", Class: 1},
		"no class": {ID: "x", Run: run},
		"bad mode": {ID: "x", Class: 1, Run: run, Mode: "loud"},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: no panic", name)
				}
			}()
			Register(c)
		}()
	}
	Register(Check{ID: "dup", Class: 1, Run: run})
	defer func() {
		if recover() == nil {
			t.Error("a second registration of the same ID did not panic")
		}
	}()
	Register(Check{ID: "dup", Class: 1, Run: run})
}

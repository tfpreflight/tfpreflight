package aws

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

func TestRegisteredChecksRunWithTheRunsAWSSettings(t *testing.T) {
	var seen *registry.AWSAccess
	registry.Register(registry.Check{ID: "wiring-probe", Class: 1, NeedsAWS: true, Run: func(_ context.Context, in registry.Input) ([]model.Finding, error) {
		seen = in.AWS
		return []model.Finding{{ID: "wiring-probe.seen", Resource: "aws_x.y", Severity: model.SeverityWarning}}, nil
	}})
	t.Cleanup(func() { registry.Unregister("wiring-probe") })

	run := RunContext{Config: sdk.Config{Region: "eu-west-2"}, Region: "eu-west-2", Account: "123456789012"}
	var checked Result
	runRegistered(context.Background(), &checked, run, nil, "6.64.0", nil)
	if seen == nil || seen.Region != "eu-west-2" || seen.Account != "123456789012" {
		t.Fatalf("check saw %+v", seen)
	}
	if len(checked.Findings) != 1 || checked.Findings[0].Severity != model.SeverityInfo {
		t.Fatalf("findings = %+v", checked.Findings)
	}

	seen, checked = nil, Result{}
	runRegistered(context.Background(), &checked, RunContext{Unresolved: "no credentials"}, nil, "6.64.0", nil)
	if seen != nil || len(checked.Findings) != 0 || !hasLine(checked.Debug, "check wiring-probe: skipped") {
		t.Fatalf("with no AWS the check should be skipped: seen=%v result=%+v", seen, checked)
	}
}

// hasLine reports whether any line starts with the prefix. Other registered
// checks may add lines of their own, so the test looks for its own.
func hasLine(lines []string, prefix string) bool {
	for _, line := range lines {
		if strings.HasPrefix(line, prefix) {
			return true
		}
	}
	return false
}

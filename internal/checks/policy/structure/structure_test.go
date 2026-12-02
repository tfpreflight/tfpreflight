package structure

import (
	"context"
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/checks/policy/policydoc"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

func plan(typ, attr, text string) []model.PlannedChange {
	return []model.PlannedChange{{Address: typ + ".t", ResourceType: typ, Action: model.ActionCreate, After: map[string]any{attr: text}}}
}

func rules(typ, attr, text string) []string {
	var ids []string
	for _, f := range Findings(policydoc.Collect(plan(typ, attr, text))) {
		ids = append(ids, strings.TrimPrefix(f.ID, CheckID+"."))
	}
	return ids
}

func TestEachBrokenRuleIsReported(t *testing.T) {
	cases := []struct {
		name, typ, attr, text, want string
	}{
		{"action without a colon", "aws_iam_policy", "policy", `{"Statement":[{"Effect":"Allow","Action":["s3:Get*","GetObject"],"Resource":"*"}]}`, "action-format"},
		{"not action without a colon", "aws_iam_policy", "policy", `{"Statement":[{"Effect":"Deny","NotAction":"s3","Resource":"*"}]}`, "action-format"},
		{"bad version", "aws_iam_policy", "policy", `{"Version":"2020-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`, "version"},
		{"no statement", "aws_iam_policy", "policy", `{"Version":"2012-10-17"}`, "statement-missing"},
		{"no effect", "aws_iam_policy", "policy", `{"Statement":[{"Action":"*","Resource":"*"}]}`, "effect"},
		{"effect that is not allow or deny", "aws_iam_policy", "policy", `{"Statement":[{"Effect":"Permit","Action":"*","Resource":"*"}]}`, "effect"},
		{"no action", "aws_iam_policy", "policy", `{"Statement":[{"Effect":"Allow","Resource":"*"}]}`, "action-missing"},
		{"action and not action", "aws_iam_policy", "policy", `{"Statement":[{"Effect":"Allow","Action":"*","NotAction":"s3:*","Resource":"*"}]}`, "action-missing"},
		{"no resource", "aws_iam_role_policy", "policy", `{"Statement":[{"Effect":"Allow","Action":"*"}]}`, "resource-missing"},
		{"principal in identity policy", "aws_iam_user_policy", "policy", `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*","Principal":{"AWS":"123456789012"}}]}`, "principal-in-identity-policy"},
		{"trust without principal", "aws_iam_role", "assume_role_policy", `{"Statement":[{"Effect":"Allow","Action":"sts:AssumeRole"}]}`, "principal-missing"},
		{"bucket policy without principal", "aws_s3_bucket_policy", "policy", `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`, "principal-missing"},
		{"sid with a dash", "aws_iam_policy", "policy", `{"Statement":[{"Sid":"read-only","Effect":"Allow","Action":"*","Resource":"*"}]}`, "sid-characters"},
		{"sid used twice", "aws_iam_policy", "policy", `{"Statement":[{"Sid":"A","Effect":"Allow","Action":"*","Resource":"*"},{"Sid":"A","Effect":"Deny","Action":"*","Resource":"*"}]}`, "sid-duplicate"},
	}
	for _, c := range cases {
		got := rules(c.typ, c.attr, c.text)
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: got %v, want [%s]", c.name, got, c.want)
		}
	}
}

func TestRightPoliciesAreSilent(t *testing.T) {
	cases := []struct{ name, typ, attr, text string }{
		{"identity", "aws_iam_policy", "policy", `{"Version":"2012-10-17","Statement":[{"Sid":"Read1","Effect":"Allow","Action":["s3:GetObject","iam:*"],"Resource":"*"}]}`},
		{"one statement object", "aws_iam_policy", "policy", `{"Version":"2008-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`},
		{"not resource and star action", "aws_iam_policy", "policy", `{"Statement":[{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::x"}]}`},
		{"trust", "aws_iam_role", "assume_role_policy", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`},
		{"resource policy with a dashed sid", "aws_s3_bucket_policy", "policy", `{"Statement":[{"Sid":"allow-read","Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"*"},{"Sid":"allow-read","Effect":"Allow","NotPrincipal":{"AWS":"123456789012"},"Action":"s3:GetObject","Resource":"*"}]}`},
		{"effect in lower case is not judged", "aws_iam_policy", "policy", `{"Statement":[{"Effect":"allow","Action":"*","Resource":"*"}]}`},
		{"not json", "aws_iam_policy", "policy", `not json`},
		{"empty sid twice", "aws_iam_policy", "policy", `{"Statement":[{"Sid":"","Effect":"Allow","Action":"*","Resource":"*"},{"Sid":"","Effect":"Allow","Action":"*","Resource":"*"}]}`},
	}
	for _, c := range cases {
		if got := rules(c.typ, c.attr, c.text); len(got) != 0 {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

func TestUnknownPolicyIsSilent(t *testing.T) {
	c := model.PlannedChange{
		Address: "aws_iam_policy.t", ResourceType: "aws_iam_policy", Action: model.ActionCreate,
		After: map[string]any{}, AfterUnknown: map[string]any{"policy": true},
	}
	if got := Findings(policydoc.Collect([]model.PlannedChange{c})); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestFindingNamesTheResourceAndStaysAWarning(t *testing.T) {
	changes := plan("aws_iam_policy", "policy", `{"Statement":[{"Effect":"Allow","Action":"GetObject","Resource":"*"}]}`)
	out := registry.Run(context.Background(), registry.Input{Changes: changes})
	if len(out.Findings) != 1 {
		t.Fatalf("got %+v", out)
	}
	f := out.Findings[0]
	if f.Resource != "aws_iam_policy.t" || f.Severity != model.SeverityInfo || !strings.HasPrefix(f.ID, CheckID) || f.Brief == "" {
		t.Fatalf("got %+v", f)
	}
}

func TestCheckIsRegisteredInShadowModeWithoutAWS(t *testing.T) {
	for _, c := range registry.Checks() {
		if c.ID == CheckID {
			if c.NeedsAWS || c.Mode != registry.Shadow || c.Class != 14 {
				t.Fatalf("got %+v", c)
			}
			return
		}
	}
	t.Fatal("not registered")
}

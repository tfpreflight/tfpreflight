package principal

import (
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/checks/policy/policydoc"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

func count(typ, attr, principal string) int {
	text := `{"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*",` + principal + `}]}`
	c := model.PlannedChange{Address: typ + ".t", ResourceType: typ, Action: model.ActionCreate, After: map[string]any{attr: text}}
	return len(Findings(policydoc.Collect([]model.PlannedChange{c})))
}

func TestBadPrincipalsAreReported(t *testing.T) {
	bad := []string{
		`"Principal":"my-user"`,
		`"Principal":{"AWS":"my-user"}`,
		`"Principal":{"AWS":"12345"}`,
		`"Principal":{"AWS":["123456789012","role/app"]}`,
		`"Principal":{"AWS":"arn:aws:iam::123456789012:role/app-*"}`,
		`"NotPrincipal":{"AWS":"arn:aws:iam::*:root"}`,
		`"Principal":{"Services":"ec2.amazonaws.com"}`,
	}
	for _, p := range bad {
		if n := count("aws_s3_bucket_policy", "policy", p); n != 1 {
			t.Errorf("%s: got %d findings", p, n)
		}
	}
}

func TestRightPrincipalsAreSilent(t *testing.T) {
	good := []string{
		`"Principal":"*"`,
		`"Principal":{"AWS":"*"}`,
		`"Principal":{"AWS":"123456789012"}`,
		`"Principal":{"AWS":["arn:aws:iam::123456789012:root","arn:aws:iam::123456789012:role/app"]}`,
		`"Principal":{"AWS":"AROAEXAMPLEEXAMPLE1"}`,
		`"Principal":{"Service":["ec2.amazonaws.com","lambda.*"]}`,
		`"Principal":{"Federated":"cognito-identity.amazonaws.com"}`,
		`"Principal":{"CanonicalUser":"79a59df900b949e55d96a1e698fbaced"}`,
		`"Principal":{}`,
		`"Action2":"x"`,
	}
	for _, p := range good {
		if n := count("aws_sqs_queue_policy", "policy", p); n != 0 {
			t.Errorf("%s: got %d findings", p, n)
		}
	}
}

func TestIdentityPoliciesAreNotRead(t *testing.T) {
	if n := count("aws_iam_policy", "policy", `"Principal":"nobody"`); n != 0 {
		t.Fatalf("got %d", n)
	}
}

func TestTrustPolicyIsRead(t *testing.T) {
	if n := count("aws_iam_role", "assume_role_policy", `"Principal":{"AWS":"nobody"}`); n != 1 {
		t.Fatalf("got %d", n)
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

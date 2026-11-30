package size

import (
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/checks/policy/policydoc"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// doc builds a policy whose size without white space is exactly n.
func doc(n int) string {
	const head, tail = `{"Statement":"`, `"}`
	return head + strings.Repeat("a", n-len(head)-len(tail)) + tail
}

func count(typ, attr, text string) int {
	c := model.PlannedChange{Address: typ + ".t", ResourceType: typ, Action: model.ActionCreate, After: map[string]any{attr: text}}
	return len(Findings(policydoc.Collect([]model.PlannedChange{c})))
}

func TestOverTheLimitIsReportedAndAtTheLimitIsNot(t *testing.T) {
	cases := []struct {
		typ, attr string
		limit     int
	}{
		{"aws_iam_policy", "policy", 6144},
		{"aws_iam_user_policy", "policy", 2048},
		{"aws_iam_group_policy", "policy", 5120},
		{"aws_iam_role_policy", "policy", 10240},
		{"aws_iam_role", "assume_role_policy", 8192},
	}
	for _, c := range cases {
		if n := count(c.typ, c.attr, doc(c.limit)); n != 0 {
			t.Errorf("%s at the limit: got %d", c.typ, n)
		}
		if n := count(c.typ, c.attr, doc(c.limit+1)); n != 1 {
			t.Errorf("%s over the limit: got %d", c.typ, n)
		}
	}
}

func TestWhiteSpaceIsNotCounted(t *testing.T) {
	text := strings.Repeat(" \n\t", 5000) + doc(2048)
	if n := count("aws_iam_user_policy", "policy", text); n != 0 {
		t.Fatalf("got %d", n)
	}
}

func TestResourcePoliciesHaveNoLimitHere(t *testing.T) {
	if n := count("aws_s3_bucket_policy", "policy", doc(50000)); n != 0 {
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

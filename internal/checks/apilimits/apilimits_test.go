package apilimits

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// fixture is the constraints format with a few made-up limits.
const fixture = `{
 "format": 1,
 "provider_version": "6.64.0",
 "resources": {
  "aws_thing": {
   "name": {"service": "thing", "operation": "CreateThing", "member": "Name", "min_length": 3, "max_length": 10, "pattern": "^[a-z-]+$"},
   "mode": {"service": "thing", "operation": "CreateThing", "member": "Mode", "enum": ["fast", "slow"]},
   "size": {"service": "thing", "operation": "CreateThing", "member": "Size", "min": 1, "max": 5},
   "odd": {"service": "thing", "operation": "CreateThing", "member": "Odd", "pattern": "(?<=a)b"}
  }
 }
}`

// use points the check at the fixture for one test.
func use(t *testing.T, data string, err error) {
	t.Helper()
	saved := readPack
	readPack = func(string) ([]byte, error) { return []byte(data), err }
	mu.Lock()
	loaded = map[string]table{}
	mu.Unlock()
	t.Cleanup(func() {
		readPack = saved
		mu.Lock()
		loaded = map[string]table{}
		mu.Unlock()
	})
}

func plan(action model.Action, after map[string]any) model.PlannedChange {
	return model.PlannedChange{Address: "aws_thing.t", ResourceType: "aws_thing", ProviderName: "registry.terraform.io/hashicorp/aws", Action: action, After: after}
}

func run1(t *testing.T, change model.PlannedChange) []model.Finding {
	t.Helper()
	use(t, fixture, nil)
	found, err := run(context.Background(), registry.Input{Changes: []model.PlannedChange{change}, RulesVersion: "6.64.0"})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestIsRegisteredInShadowAndNeverNeedsAWS(t *testing.T) {
	for _, c := range registry.Checks() {
		if c.ID == CheckID {
			if c.Class != 20 || c.NeedsAWS || (c.Mode != registry.Shadow && c.Mode != "") {
				t.Errorf("check = %+v", c)
			}
			return
		}
	}
	t.Fatal("the check is not registered")
}

func TestTooLongIsFoundAndValidTwinIsSilent(t *testing.T) {
	fail := run1(t, plan(model.ActionCreate, map[string]any{"name": "abcdefghijk"}))
	if len(fail) != 1 || fail[0].ID != CheckID+".too-long" || fail[0].Resource != "aws_thing.t" {
		t.Fatalf("fail case: %+v", fail)
	}
	if !strings.Contains(fail[0].Brief, "11 characters") || !strings.Contains(fail[0].Brief, "at most 10") {
		t.Errorf("brief = %q", fail[0].Brief)
	}
	if got := run1(t, plan(model.ActionCreate, map[string]any{"name": "abcdefghij"})); len(got) != 0 {
		t.Errorf("a value at the limit must stay silent: %+v", got)
	}
}

func TestTooShortPatternEnumAndRange(t *testing.T) {
	cases := []struct {
		name  string
		after map[string]any
		id    string
	}{
		{"short", map[string]any{"name": "ab"}, ".too-short"},
		{"pattern", map[string]any{"name": "ABCDE"}, ".bad-pattern"},
		{"enum", map[string]any{"mode": "medium"}, ".not-allowed"},
		{"small", map[string]any{"size": float64(0)}, ".too-small"},
		{"large", map[string]any{"size": float64(6)}, ".too-large"},
	}
	for _, c := range cases {
		got := run1(t, plan(model.ActionCreate, c.after))
		if len(got) != 1 || got[0].ID != CheckID+c.id {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
	for _, ok := range []map[string]any{{"name": "abc-def"}, {"mode": "fast"}, {"size": float64(5)}} {
		if got := run1(t, plan(model.ActionCreate, ok)); len(got) != 0 {
			t.Errorf("%v must be silent: %+v", ok, got)
		}
	}
}

func TestOneFindingPerAttributeWithEveryProblem(t *testing.T) {
	got := run1(t, plan(model.ActionCreate, map[string]any{"name": "ABCDEFGHIJKL"}))
	if len(got) != 1 {
		t.Fatalf("findings = %d, want 1", len(got))
	}
	problems := 0
	for _, d := range got[0].Details {
		if d.Label == "Problem" {
			problems++
		}
	}
	if problems != 2 {
		t.Errorf("problems = %d, want 2 (too long and bad pattern)", problems)
	}
}

func TestEnumFindingsAreLowConfidenceAndSayTheListCanBeOld(t *testing.T) {
	got := run1(t, plan(model.ActionCreate, map[string]any{"mode": "medium"}))
	if got[0].Confidence != model.ConfidenceLow || len(got[0].Notes) == 0 {
		t.Errorf("finding: %+v", got[0])
	}
}

func TestWhatIsSkipped(t *testing.T) {
	skipped := map[string]model.PlannedChange{
		"empty":  plan(model.ActionCreate, map[string]any{"name": ""}),
		"null":   plan(model.ActionCreate, map[string]any{"name": nil}),
		"absent": plan(model.ActionCreate, map[string]any{}),
		"wrong":  plan(model.ActionCreate, map[string]any{"name": true}),
		"delete": plan(model.ActionDelete, map[string]any{"name": "abcdefghijk"}),
		"noop":   plan(model.ActionNoOp, map[string]any{"name": "abcdefghijk"}),
		"unknown": func() model.PlannedChange {
			c := plan(model.ActionCreate, map[string]any{"name": "abcdefghijk"})
			c.AfterUnknown = map[string]any{"name": true}
			return c
		}(),
		"unchanged update": func() model.PlannedChange {
			c := plan(model.ActionUpdate, map[string]any{"name": "abcdefghijk"})
			c.Before = map[string]any{"name": "abcdefghijk"}
			return c
		}(),
		"other resource": func() model.PlannedChange {
			c := plan(model.ActionCreate, map[string]any{"name": "abcdefghijk"})
			c.ResourceType = "aws_other"
			return c
		}(),
		"unreadable pattern": plan(model.ActionCreate, map[string]any{"odd": "anything"}),
	}
	for name, change := range skipped {
		if got := run1(t, change); len(got) != 0 {
			t.Errorf("%s: want silence, got %+v", name, got)
		}
	}
	changed := plan(model.ActionUpdate, map[string]any{"name": "abcdefghijk"})
	changed.Before = map[string]any{"name": "abc"}
	if got := run1(t, changed); len(got) != 1 {
		t.Errorf("an update that changes the value must be checked: %+v", got)
	}
}

func TestFindingNeverQuotesTheValue(t *testing.T) {
	secret := "TopSecretValueThatIsTooLongAndHasCaps"
	got := run1(t, plan(model.ActionCreate, map[string]any{"name": secret}))
	if len(got) != 1 {
		t.Fatalf("findings = %d", len(got))
	}
	text := strings.Join([]string{got[0].Brief, got[0].Problem, got[0].Reason, got[0].Next}, " ")
	for _, d := range got[0].Details {
		text += " " + d.Value
	}
	if strings.Contains(text, secret) {
		t.Error("the finding repeats the planned value")
	}
}

func TestNoPackMeansNoFindingsAndNoError(t *testing.T) {
	use(t, "", &fs.PathError{Op: "open", Path: "x", Err: fs.ErrNotExist})
	got, err := run(context.Background(), registry.Input{Changes: []model.PlannedChange{plan(model.ActionCreate, map[string]any{"name": "abcdefghijk"})}, RulesVersion: "6.64.0"})
	if err != nil || len(got) != 0 {
		t.Errorf("got %+v err=%v", got, err)
	}
}

func TestUnreadablePackIsCouldNotCheck(t *testing.T) {
	for name, data := range map[string]string{
		"not json":      "{",
		"other format":  `{"format": 2, "provider_version": "6.64.0", "resources": {}}`,
		"other version": `{"format": 1, "provider_version": "6.1.0", "resources": {}}`,
	} {
		use(t, data, nil)
		if _, err := run(context.Background(), registry.Input{RulesVersion: "6.64.0"}); err == nil {
			t.Errorf("%s: want an error, so the run says it could not check", name)
		}
	}
	use(t, "", errors.New("disk"))
	if _, err := run(context.Background(), registry.Input{RulesVersion: "6.64.0"}); err == nil {
		t.Error("a read error must be could-not-check")
	}
}

func TestRegistryShowsFindingsAsInformationOnly(t *testing.T) {
	use(t, fixture, nil)
	out := registry.Run(context.Background(), registry.Input{
		Changes:      []model.PlannedChange{plan(model.ActionCreate, map[string]any{"name": "abcdefghijk"})},
		RulesVersion: "6.64.0",
	})
	var mine []model.Finding
	for _, f := range out.Findings {
		if strings.HasPrefix(f.ID, CheckID) {
			mine = append(mine, f)
		}
	}
	if len(mine) != 1 || mine[0].Severity != model.SeverityInfo || mine[0].Notes[0] != registry.ShadowNote {
		t.Errorf("findings = %+v", mine)
	}
}

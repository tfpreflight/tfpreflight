package planattr

import (
	"testing"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

func TestStrings(t *testing.T) {
	change := model.PlannedChange{
		Action: model.ActionUpdate,
		Before: map[string]any{"root": []any{map[string]any{"key": "old"}}, "top": "same"},
		After: map[string]any{
			"root": []any{map[string]any{"key": "new"}, map[string]any{"key": "second"}},
			"top":  "same",
		},
	}
	got := Strings(change, "root.key")
	if len(got) != 2 || got[0].Path != "root.0.key" || !got[0].Changed || !got[1].Changed {
		t.Fatalf("got %+v", got)
	}
	if got := Strings(change, "top"); len(got) != 1 || got[0].Changed {
		t.Fatalf("unchanged value must not be marked changed: %+v", got)
	}
}

func TestUnknownAndCreatedHereAreSkipped(t *testing.T) {
	change := model.PlannedChange{
		Action:       model.ActionCreate,
		After:        map[string]any{"key": nil, "other": "x"},
		AfterUnknown: map[string]any{"key": true, "other": true},
		CreatedHere:  map[string]bool{"made": true},
	}
	if got := Strings(change, "key"); len(got) != 0 {
		t.Fatalf("unknown value returned: %+v", got)
	}
	if got := Strings(change, "other"); len(got) != 0 {
		t.Fatalf("unknown flag ignored: %+v", got)
	}
	change.After = map[string]any{"made": "arn:x"}
	if got := Strings(change, "made"); len(got) != 0 {
		t.Fatalf("created-here value returned: %+v", got)
	}
}

func TestDeleteAndNoOpAreSkipped(t *testing.T) {
	for _, a := range []model.Action{model.ActionDelete, model.ActionNoOp} {
		if got := Strings(model.PlannedChange{Action: a, After: map[string]any{"k": "v"}}, "k"); got != nil {
			t.Fatalf("%s: %+v", a, got)
		}
	}
}

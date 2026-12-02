package policydoc

import (
	"testing"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

func change(typ string, action model.Action, after, unknown map[string]any) model.PlannedChange {
	return model.PlannedChange{Address: typ + ".t", ResourceType: typ, Action: action, After: after, AfterUnknown: unknown}
}

func TestCollectReadsKnownPolicies(t *testing.T) {
	docs := Collect([]model.PlannedChange{
		change("aws_iam_policy", model.ActionCreate, map[string]any{"policy": `{"Version":"2012-10-17"}`}, map[string]any{}),
		change("aws_iam_role", model.ActionUpdate, map[string]any{"assume_role_policy": `{"a":1}`}, nil),
	})
	if len(docs) != 2 || docs[0].Kind != Identity || docs[1].Kind != Trust {
		t.Fatalf("got %+v", docs)
	}
	if docs[0].Parsed["Version"] != "2012-10-17" || docs[0].Limit != 6144 {
		t.Fatalf("got %+v", docs[0])
	}
}

func TestCollectSaysNothingWhenTheValueIsNotKnown(t *testing.T) {
	cases := map[string]model.PlannedChange{
		"unknown":   change("aws_iam_policy", model.ActionCreate, map[string]any{}, map[string]any{"policy": true}),
		"empty":     change("aws_kms_key", model.ActionCreate, map[string]any{"policy": " "}, nil),
		"null":      change("aws_kms_key", model.ActionCreate, map[string]any{"policy": nil}, nil),
		"not text":  change("aws_iam_policy", model.ActionCreate, map[string]any{"policy": 7.0}, nil),
		"deleted":   change("aws_iam_policy", model.ActionDelete, map[string]any{"policy": "{}"}, nil),
		"unchanged": change("aws_iam_policy", model.ActionNoOp, map[string]any{"policy": "{}"}, nil),
		"no after":  {Address: "x", ResourceType: "aws_iam_policy", Action: model.ActionCreate},
		"other":     change("aws_instance", model.ActionCreate, map[string]any{"policy": "{}"}, nil),
	}
	for name, c := range cases {
		if docs := Collect([]model.PlannedChange{c}); len(docs) != 0 {
			t.Errorf("%s: got %+v", name, docs)
		}
	}
}

func TestCollectReadsInlinePolicyBlocks(t *testing.T) {
	c := change("aws_iam_role", model.ActionCreate,
		map[string]any{"inline_policy": []any{
			map[string]any{"name": "a", "policy": `{"x":1}`},
			map[string]any{"name": "b"},
			map[string]any{"name": "c", "policy": `{"y":1}`},
		}},
		map[string]any{"inline_policy": []any{map[string]any{}, map[string]any{}, map[string]any{"policy": true}}})
	docs := Collect([]model.PlannedChange{c})
	if len(docs) != 1 || docs[0].Attribute != "inline_policy.policy" || docs[0].Text != `{"x":1}` {
		t.Fatalf("got %+v", docs)
	}
}

func TestParsedIsNilForTextThatIsNotAnObject(t *testing.T) {
	for _, text := range []string{"[1]", "not json", `"text"`} {
		docs := Collect([]model.PlannedChange{change("aws_iam_policy", model.ActionCreate, map[string]any{"policy": text}, nil)})
		if len(docs) != 1 || docs[0].Parsed != nil {
			t.Errorf("%q: got %+v", text, docs)
		}
	}
}

func TestStatementsAcceptsOneObjectOrAList(t *testing.T) {
	if got := Statements(map[string]any{"Statement": map[string]any{"a": 1}}); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
	if got := Statements(map[string]any{"Statement": []any{map[string]any{}, "x", map[string]any{}}}); len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if got := Statements(map[string]any{"Statement": "x"}); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestStringsAndSize(t *testing.T) {
	if got := Strings([]any{"a", 1.0, "b"}); len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	if got := Strings("a"); len(got) != 1 || Strings(3.0) != nil {
		t.Fatalf("got %v", got)
	}
	if n := SizeWithoutSpace("{ \"a\": 1,\n\t\"b\" : 2 }"); n != 13 {
		t.Fatalf("got %d", n)
	}
}

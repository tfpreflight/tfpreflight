package netplan

import (
	"testing"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

func res(addr, typ string, after, unknown map[string]any) model.PlannedChange {
	return model.PlannedChange{Address: addr, ResourceType: typ, Action: model.ActionCreate, After: after, AfterUnknown: unknown}
}

func planJSON(resources string) []byte {
	return []byte(`{"configuration":{"root_module":{"resources":[` + resources + `],"module_calls":{"net":{"module":{"resources":[` +
		`{"type":"aws_subnet","name":"s","mode":"managed","expressions":{"vpc_id":{"references":["aws_vpc.v.id","aws_vpc.v"]}}}]}}}}}}`)
}

func subnetRef(refs string) string {
	return `{"type":"aws_subnet","name":"s","mode":"managed","expressions":{"vpc_id":{"references":[` + refs + `]}}}`
}

var unknownVPC = map[string]any{"vpc_id": true}

func TestTargetFollowsASingleReference(t *testing.T) {
	changes := []model.PlannedChange{res("aws_vpc.v", "aws_vpc", nil, nil), res("aws_subnet.s", "aws_subnet", map[string]any{}, unknownVPC)}
	p := Parse(changes, planJSON(subnetRef(`"aws_vpc.v.id","aws_vpc.v"`)))
	if got, ok := p.Target(changes[1], "vpc_id", "aws_vpc"); !ok || got != "aws_vpc.v" {
		t.Fatalf("got %q %v", got, ok)
	}
}

func TestTargetSaysNothingWhenNotSure(t *testing.T) {
	vpcs := []model.PlannedChange{res("aws_vpc.v[0]", "aws_vpc", nil, nil), res("aws_vpc.v[1]", "aws_vpc", nil, nil)}
	subnet := res("aws_subnet.s", "aws_subnet", map[string]any{}, unknownVPC)
	cases := map[string]string{
		"two instances, no index":      `"aws_vpc.v"`,
		"another kind of reference":    `"aws_vpc.v[0].id","aws_vpc.v[0]","aws_vpc.v","var.x"`,
		"two different resources":      `"aws_vpc.v[0]","aws_vpc.v[1]"`,
		"a module output":              `"module.net.vpc_id"`,
		"an index that does not exist": `"aws_vpc.v[7]"`,
		"nothing":                      ``,
	}
	for name, refs := range cases {
		p := Parse(append([]model.PlannedChange{subnet}, vpcs...), planJSON(subnetRef(refs)))
		if got, ok := p.Target(subnet, "vpc_id", "aws_vpc"); ok {
			t.Errorf("%s: got %q", name, got)
		}
	}
	p := Parse(append([]model.PlannedChange{subnet}, vpcs...), []byte("not json"))
	if _, ok := p.Target(subnet, "vpc_id", "aws_vpc"); ok {
		t.Error("bad plan JSON: got an answer")
	}
}

func TestTargetUsesTheIndexWhenGiven(t *testing.T) {
	vpcs := []model.PlannedChange{res("aws_vpc.v[0]", "aws_vpc", nil, nil), res("aws_vpc.v[1]", "aws_vpc", nil, nil)}
	subnet := res("aws_subnet.s", "aws_subnet", map[string]any{}, unknownVPC)
	p := Parse(append([]model.PlannedChange{subnet}, vpcs...), planJSON(subnetRef(`"aws_vpc.v[1].id","aws_vpc.v[1]","aws_vpc.v","count.index"`)))
	if got, ok := p.Target(subnet, "vpc_id", "aws_vpc"); !ok || got != "aws_vpc.v[1]" {
		t.Fatalf("got %q %v", got, ok)
	}
}

func TestTargetInsideAModule(t *testing.T) {
	changes := []model.PlannedChange{
		res(`module.net["a"].aws_vpc.v`, "aws_vpc", nil, nil),
		res(`module.net["b"].aws_vpc.v`, "aws_vpc", nil, nil),
		res(`module.net["b"].aws_subnet.s`, "aws_subnet", map[string]any{}, unknownVPC),
	}
	p := Parse(changes, planJSON(""))
	if got, ok := p.Target(changes[2], "vpc_id", "aws_vpc"); !ok || got != `module.net["b"].aws_vpc.v` {
		t.Fatalf("got %q %v", got, ok)
	}
}

func TestADeletedVPCIsNotATarget(t *testing.T) {
	vpc := res("aws_vpc.v", "aws_vpc", nil, nil)
	vpc.Action = model.ActionDelete
	subnet := res("aws_subnet.s", "aws_subnet", map[string]any{}, unknownVPC)
	p := Parse([]model.PlannedChange{vpc, subnet}, planJSON(subnetRef(`"aws_vpc.v"`)))
	if _, ok := p.Target(subnet, "vpc_id", "aws_vpc"); ok {
		t.Fatal("got an answer")
	}
}

func TestGroupPrefersAKnownValue(t *testing.T) {
	known := res("aws_subnet.s", "aws_subnet", map[string]any{"vpc_id": "vpc-1"}, map[string]any{})
	if got, ok := Parse(nil, nil).Group(known, "vpc_id", "aws_vpc"); !ok || got != "id:vpc-1" {
		t.Fatalf("got %q %v", got, ok)
	}
	none := res("aws_subnet.s", "aws_subnet", map[string]any{}, map[string]any{})
	if _, ok := Parse(nil, nil).Group(none, "vpc_id", "aws_vpc"); ok {
		t.Fatal("got an answer for an unset value")
	}
}

func TestHelpers(t *testing.T) {
	c := res("a.b", "x", map[string]any{"l": []any{"a", "b"}, "bad": []any{1.0}, "n": 3.0, "s": "t", "null": nil},
		map[string]any{"u": true, "partly": []any{true}, "no": false, "listfalse": []any{false, false}, "odd": "x"})
	if l, ok := List(c, "l"); !ok || len(l) != 2 {
		t.Error("list")
	}
	if _, ok := List(c, "bad"); ok {
		t.Error("list of numbers")
	}
	if l, ok := List(c, "null"); !ok || len(l) != 0 {
		t.Error("null list")
	}
	if _, ok := List(c, "u"); ok {
		t.Error("unknown list")
	}
	if !Unknown(c, "partly") || !Unknown(c, "odd") || Unknown(c, "no") || Unknown(c, "listfalse") || Unknown(c, "missing") {
		t.Error("unknown")
	}
	if n, ok := Number(c, "n"); !ok || n != 3 {
		t.Error("number")
	}
	if _, ok := Number(c, "s"); ok {
		t.Error("text as number")
	}
	for addr, want := range map[string]string{`module.a["x.y"].aws_vpc.v[1]`: `module.a["x.y"]`, "aws_vpc.v": ""} {
		if got, _ := split(addr); got != want {
			t.Errorf("%s: got %q", addr, got)
		}
	}
}

func TestConfiguredSaysIfTheConfigurationSetsAnAttribute(t *testing.T) {
	c := res("aws_subnet.s", "aws_subnet", map[string]any{}, nil)
	p := Parse([]model.PlannedChange{c}, planJSON(subnetRef(`"aws_vpc.v"`)))
	if set, known := p.Configured(c, "vpc_id"); !set || !known {
		t.Errorf("vpc_id: %v %v", set, known)
	}
	if set, known := p.Configured(c, "cidr_block"); set || !known {
		t.Errorf("cidr_block: %v %v", set, known)
	}
	if _, known := Parse([]model.PlannedChange{c}, nil).Configured(c, "vpc_id"); known {
		t.Error("no configuration should not be known")
	}
}

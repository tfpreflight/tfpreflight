package sgduplicate

import (
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/checks/network/netplan"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

func classic(addr, group, direction, proto string, from, to float64, cidrs ...any) model.PlannedChange {
	return model.PlannedChange{
		Address: addr, ResourceType: "aws_security_group_rule", Action: model.ActionCreate,
		After: map[string]any{"security_group_id": group, "type": direction, "protocol": proto, "from_port": from, "to_port": to, "cidr_blocks": cidrs},
	}
}

func modern(addr, group string) model.PlannedChange {
	return model.PlannedChange{
		Address: addr, ResourceType: "aws_vpc_security_group_ingress_rule", Action: model.ActionCreate,
		After: map[string]any{"security_group_id": group, "ip_protocol": "tcp", "from_port": 22.0, "to_port": 22.0, "cidr_ipv4": "10.0.0.0/8"},
	}
}

func count(changes ...model.PlannedChange) int {
	return len(Findings(netplan.Parse(changes, nil)))
}

func TestDuplicatesAreReportedOnBothRules(t *testing.T) {
	cases := map[string][]model.PlannedChange{
		"classic, one shared source": {
			classic("aws_security_group_rule.a", "sg-1", "ingress", "tcp", 443, 443, "10.0.0.0/16"),
			classic("aws_security_group_rule.b", "sg-1", "ingress", "tcp", 443, 443, "10.0.0.0/16", "10.2.0.0/16"),
		},
		"protocol written two ways": {
			classic("aws_security_group_rule.a", "sg-1", "ingress", "tcp", 443, 443, "10.0.0.0/16"),
			classic("aws_security_group_rule.b", "sg-1", "ingress", "6", 443, 443, "10.0.0.5/16"),
		},
		"all protocols ignore ports": {
			classic("aws_security_group_rule.a", "sg-1", "egress", "-1", 0, 0, "0.0.0.0/0"),
			classic("aws_security_group_rule.b", "sg-1", "egress", "all", 1, 2, "0.0.0.0/0"),
		},
		"modern": {
			modern("aws_vpc_security_group_ingress_rule.a", "sg-1"),
			modern("aws_vpc_security_group_ingress_rule.b", "sg-1"),
		},
		"one of each kind": {
			classic("aws_security_group_rule.a", "sg-1", "ingress", "tcp", 22, 22, "10.0.0.0/8"),
			modern("aws_vpc_security_group_ingress_rule.b", "sg-1"),
		},
	}
	for name, changes := range cases {
		if n := count(changes...); n != 2 {
			t.Errorf("%s: got %d", name, n)
		}
	}
}

func TestDifferentRulesAreSilent(t *testing.T) {
	base := classic("aws_security_group_rule.a", "sg-1", "ingress", "tcp", 443, 443, "10.0.0.0/16")
	cases := map[string]model.PlannedChange{
		"other port":      classic("aws_security_group_rule.b", "sg-1", "ingress", "tcp", 444, 444, "10.0.0.0/16"),
		"other group":     classic("aws_security_group_rule.b", "sg-2", "ingress", "tcp", 443, 443, "10.0.0.0/16"),
		"other direction": classic("aws_security_group_rule.b", "sg-1", "egress", "tcp", 443, 443, "10.0.0.0/16"),
		"other protocol":  classic("aws_security_group_rule.b", "sg-1", "ingress", "udp", 443, 443, "10.0.0.0/16"),
		"other source":    classic("aws_security_group_rule.b", "sg-1", "ingress", "tcp", 443, 443, "10.1.0.0/16"),
		"no source":       classic("aws_security_group_rule.b", "sg-1", "ingress", "tcp", 443, 443),
	}
	for name, other := range cases {
		if n := count(base, other); n != 0 {
			t.Errorf("%s: got %d", name, n)
		}
	}
}

func TestUnknownPartsAreLeftOut(t *testing.T) {
	a := modern("aws_vpc_security_group_ingress_rule.a", "sg-1")
	b := modern("aws_vpc_security_group_ingress_rule.b", "sg-1")
	b.AfterUnknown = map[string]any{"cidr_ipv4": true}
	if n := count(a, b); n != 0 {
		t.Errorf("unknown source: got %d", n)
	}
	c := modern("aws_vpc_security_group_ingress_rule.c", "")
	c.AfterUnknown = map[string]any{"security_group_id": true}
	d := c
	d.Address = "aws_vpc_security_group_ingress_rule.d"
	if n := count(c, d); n != 0 {
		t.Errorf("group not traced: got %d", n)
	}
}

func TestGroupFromTheSamePlanIsTraced(t *testing.T) {
	rule := func(name string) model.PlannedChange {
		return model.PlannedChange{
			Address: "aws_vpc_security_group_ingress_rule." + name, ResourceType: "aws_vpc_security_group_ingress_rule", Action: model.ActionCreate,
			After:        map[string]any{"ip_protocol": "tcp", "from_port": 22.0, "to_port": 22.0, "cidr_ipv4": "10.0.0.0/8"},
			AfterUnknown: map[string]any{"security_group_id": true},
		}
	}
	group := model.PlannedChange{Address: "aws_security_group.g", ResourceType: "aws_security_group", Action: model.ActionCreate, After: map[string]any{}}
	cfg := []byte(`{"configuration":{"root_module":{"resources":[` +
		`{"type":"aws_vpc_security_group_ingress_rule","name":"a","mode":"managed","expressions":{"security_group_id":{"references":["aws_security_group.g.id","aws_security_group.g"]}}},` +
		`{"type":"aws_vpc_security_group_ingress_rule","name":"b","mode":"managed","expressions":{"security_group_id":{"references":["aws_security_group.g.id","aws_security_group.g"]}}}]}}}`)
	if got := Findings(netplan.Parse([]model.PlannedChange{group, rule("a"), rule("b")}, cfg)); len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestOnlyChangingRulesAreReported(t *testing.T) {
	old := classic("aws_security_group_rule.old", "sg-1", "ingress", "tcp", 443, 443, "10.0.0.0/16")
	old.Action = model.ActionNoOp
	fresh := classic("aws_security_group_rule.new", "sg-1", "ingress", "tcp", 443, 443, "10.0.0.0/16")
	if got := Findings(netplan.Parse([]model.PlannedChange{old, fresh}, nil)); len(got) != 1 || got[0].Resource != "aws_security_group_rule.new" {
		t.Fatalf("got %+v", got)
	}
}

func TestAnUnsetSourceGroupDoesNotHideADuplicate(t *testing.T) {
	rule := func(name string) model.PlannedChange {
		c := classic("aws_security_group_rule."+name, "sg-1", "ingress", "tcp", 443, 443, "10.0.0.0/16")
		c.AfterUnknown = map[string]any{"cidr_blocks": []any{false}, "source_security_group_id": true}
		return c
	}
	cfg := []byte(`{"configuration":{"root_module":{"resources":[` +
		`{"type":"aws_security_group_rule","name":"a","mode":"managed","expressions":{"cidr_blocks":{}}},` +
		`{"type":"aws_security_group_rule","name":"b","mode":"managed","expressions":{"cidr_blocks":{}}}]}}}`)
	changes := []model.PlannedChange{rule("a"), rule("b")}
	if got := Findings(netplan.Parse(changes, cfg)); len(got) != 2 {
		t.Fatalf("not set: got %d", len(got))
	}
	// Without the configuration, an unknown source might be a real one.
	if got := Findings(netplan.Parse(changes, nil)); len(got) != 0 {
		t.Fatalf("no configuration: got %d", len(got))
	}
}

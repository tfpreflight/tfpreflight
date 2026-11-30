package subnetoverlap

import (
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/checks/network/netplan"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

func known(addr, cidr, vpc string) model.PlannedChange {
	return model.PlannedChange{
		Address: addr, ResourceType: "aws_subnet", Action: model.ActionCreate,
		After: map[string]any{"cidr_block": cidr, "vpc_id": vpc}, AfterUnknown: map[string]any{},
	}
}

func traced(addr, cidr string) model.PlannedChange {
	return model.PlannedChange{
		Address: addr, ResourceType: "aws_subnet", Action: model.ActionCreate,
		After: map[string]any{"cidr_block": cidr}, AfterUnknown: map[string]any{"vpc_id": true},
	}
}

func vpc(addr string) model.PlannedChange {
	return model.PlannedChange{Address: addr, ResourceType: "aws_vpc", Action: model.ActionCreate, After: map[string]any{}}
}

// config writes each named subnet from the given VPC resource.
func config(subnets map[string]string) []byte {
	out := `{"configuration":{"root_module":{"resources":[`
	first := true
	for name, v := range subnets {
		if !first {
			out += ","
		}
		first = false
		out += `{"type":"aws_subnet","name":"` + name + `","mode":"managed","expressions":{"vpc_id":{"references":["aws_vpc.` + v + `.id","aws_vpc.` + v + `"]}}}`
	}
	return []byte(out + `]}}}`)
}

func count(changes []model.PlannedChange, subnets map[string]string) int {
	return len(Findings(netplan.Parse(changes, config(subnets))))
}

func TestOverlapInOneVPCIsReportedOnBoth(t *testing.T) {
	changes := []model.PlannedChange{vpc("aws_vpc.v"), traced("aws_subnet.a", "10.0.1.0/24"), traced("aws_subnet.b", "10.0.1.128/25")}
	if n := count(changes, map[string]string{"a": "v", "b": "v"}); n != 2 {
		t.Fatalf("got %d", n)
	}
	same := []model.PlannedChange{known("aws_subnet.a", "10.0.1.0/24", "vpc-1"), known("aws_subnet.b", "10.0.1.7/24", "vpc-1")}
	if n := count(same, nil); n != 2 {
		t.Fatalf("known VPC ID, host bits set: got %d", n)
	}
}

func TestNoOverlapIsSilent(t *testing.T) {
	cases := map[string][]model.PlannedChange{
		"next to each other": {known("aws_subnet.a", "10.0.1.0/24", "vpc-1"), known("aws_subnet.b", "10.0.2.0/24", "vpc-1")},
		"other VPC ID":       {known("aws_subnet.a", "10.0.1.0/24", "vpc-1"), known("aws_subnet.b", "10.0.1.0/24", "vpc-2")},
		"other VPC resource": {vpc("aws_vpc.v"), vpc("aws_vpc.w"), traced("aws_subnet.a", "10.0.1.0/24"), traced("aws_subnet.b", "10.0.1.0/24")},
		"unknown range":      {known("aws_subnet.a", "10.0.1.0/24", "vpc-1"), {Address: "aws_subnet.b", ResourceType: "aws_subnet", Action: model.ActionCreate, After: map[string]any{"vpc_id": "vpc-1"}, AfterUnknown: map[string]any{"cidr_block": true}}},
		"IPv6":               {known("aws_subnet.a", "2001:db8::/64", "vpc-1"), known("aws_subnet.b", "2001:db8::/64", "vpc-1")},
	}
	refs := map[string]string{"a": "v", "b": "w"}
	for name, changes := range cases {
		if n := count(changes, refs); n != 0 {
			t.Errorf("%s: got %d", name, n)
		}
	}
}

func TestTwoUntracedSubnetsAreNotCompared(t *testing.T) {
	changes := []model.PlannedChange{vpc("aws_vpc.v"), traced("aws_subnet.a", "10.0.1.0/24"), traced("aws_subnet.b", "10.0.1.0/24")}
	if n := count(changes, nil); n != 0 {
		t.Fatalf("got %d", n)
	}
}

func TestOnlyChangingSubnetsAreReported(t *testing.T) {
	old := known("aws_subnet.old", "10.0.1.0/24", "vpc-1")
	old.Action = model.ActionNoOp
	fresh := known("aws_subnet.new", "10.0.1.0/24", "vpc-1")
	got := Findings(netplan.Parse([]model.PlannedChange{old, fresh}, nil))
	if len(got) != 1 || got[0].Resource != "aws_subnet.new" {
		t.Fatalf("got %+v", got)
	}
	gone := known("aws_subnet.gone", "10.0.1.0/24", "vpc-1")
	gone.Action = model.ActionDelete
	if n := count([]model.PlannedChange{gone, fresh}, nil); n != 0 {
		t.Fatalf("deleted subnet: got %d", n)
	}
}

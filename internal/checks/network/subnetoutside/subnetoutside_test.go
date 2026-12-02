package subnetoutside

import (
	"context"
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/checks/network/netplan"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

func vpc() model.PlannedChange {
	after := map[string]any{"cidr_block": "10.0.0.0/16"}
	return model.PlannedChange{Address: "aws_vpc.v", ResourceType: "aws_vpc", Action: model.ActionCreate, After: after}
}

func assoc(addr, cidr string, unknownCIDR bool) model.PlannedChange {
	c := model.PlannedChange{
		Address: addr, ResourceType: "aws_vpc_ipv4_cidr_block_association", Action: model.ActionCreate,
		After: map[string]any{}, AfterUnknown: map[string]any{"vpc_id": true},
	}
	if unknownCIDR {
		c.AfterUnknown = map[string]any{"vpc_id": true, "cidr_block": true}
	} else {
		c.After = map[string]any{"cidr_block": cidr}
	}
	return c
}

func subnet(cidr string) model.PlannedChange {
	return model.PlannedChange{
		Address: "aws_subnet.s", ResourceType: "aws_subnet", Action: model.ActionCreate,
		After: map[string]any{"cidr_block": cidr}, AfterUnknown: map[string]any{"vpc_id": true},
	}
}

// config says which VPC each resource is written from.
func config(vpcRefs map[string]string) []byte {
	out := `{"configuration":{"root_module":{"resources":[`
	first := true
	for name, ref := range vpcRefs {
		typ := "aws_subnet"
		if strings.HasPrefix(name, "assoc") {
			typ = "aws_vpc_ipv4_cidr_block_association"
		}
		if !first {
			out += ","
		}
		first = false
		out += `{"type":"` + typ + `","name":"` + name + `","mode":"managed","expressions":{"vpc_id":{"references":["` + ref + `.id","` + ref + `"]}}}`
	}
	return []byte(out + `]}}}`)
}

func count(changes []model.PlannedChange, refs map[string]string) int {
	return len(Findings(netplan.Parse(changes, config(refs))))
}

func TestSubnetOutsideItsVPCIsReported(t *testing.T) {
	changes := []model.PlannedChange{vpc(), subnet("10.1.0.0/24")}
	if n := count(changes, map[string]string{"s": "aws_vpc.v"}); n != 1 {
		t.Fatalf("got %d", n)
	}
}

func TestSubnetInsideIsSilent(t *testing.T) {
	cases := map[string]string{"inside": "10.0.5.0/24", "whole range": "10.0.0.0/16", "host bits set": "10.0.5.7/24"}
	for name, cidr := range cases {
		changes := []model.PlannedChange{vpc(), subnet(cidr)}
		if n := count(changes, map[string]string{"s": "aws_vpc.v"}); n != 0 {
			t.Errorf("%s: got %d", name, n)
		}
	}
}

func TestSecondaryRangeCountsAndAnUntracedOneSilencesTheCheck(t *testing.T) {
	refs := map[string]string{"s": "aws_vpc.v", "assoc": "aws_vpc.v"}
	base := []model.PlannedChange{vpc(), subnet("172.16.1.0/24")}
	if n := count(append(base, assoc("aws_vpc_ipv4_cidr_block_association.assoc", "172.16.0.0/16", false)), refs); n != 0 {
		t.Errorf("secondary range: got %d", n)
	}
	if n := count(append(base, assoc("aws_vpc_ipv4_cidr_block_association.assoc", "", true)), refs); n != 0 {
		t.Errorf("unknown secondary range: got %d", n)
	}
	other := map[string]string{"s": "aws_vpc.v", "assoc": "module.x.vpc"}
	if n := count(append(base, assoc("aws_vpc_ipv4_cidr_block_association.assoc", "172.16.0.0/16", false)), other); n != 0 {
		t.Errorf("untraced association: got %d", n)
	}
}

func TestSilentWhenTheVPCRangeOrLinkIsNotKnown(t *testing.T) {
	pool := model.PlannedChange{Address: "aws_vpc.v", ResourceType: "aws_vpc", Action: model.ActionCreate, After: map[string]any{}, AfterUnknown: map[string]any{"cidr_block": true}}
	if n := count([]model.PlannedChange{pool, subnet("10.1.0.0/24")}, map[string]string{"s": "aws_vpc.v"}); n != 0 {
		t.Errorf("unknown VPC range: got %d", n)
	}
	known := subnet("10.1.0.0/24")
	known.After = map[string]any{"cidr_block": "10.1.0.0/24", "vpc_id": "vpc-123"}
	known.AfterUnknown = map[string]any{}
	if n := count([]model.PlannedChange{vpc(), known}, map[string]string{"s": "aws_vpc.v"}); n != 0 {
		t.Errorf("known vpc_id: got %d", n)
	}
	if n := count([]model.PlannedChange{vpc(), subnet("10.1.0.0/24")}, nil); n != 0 {
		t.Errorf("no configuration: got %d", n)
	}
	v6 := subnet("2001:db8::/64")
	if n := count([]model.PlannedChange{vpc(), v6}, map[string]string{"s": "aws_vpc.v"}); n != 0 {
		t.Errorf("IPv6 subnet: got %d", n)
	}
}

func TestRegisteredInShadowModeWithoutAWS(t *testing.T) {
	changes := []model.PlannedChange{vpc(), subnet("10.1.0.0/24")}
	out := registry.Run(context.Background(), registry.Input{Changes: changes, PlanJSON: config(map[string]string{"s": "aws_vpc.v"})})
	if len(out.Findings) != 1 || out.Findings[0].Severity != model.SeverityInfo || out.Findings[0].Resource != "aws_subnet.s" {
		t.Fatalf("got %+v", out)
	}
	for _, c := range registry.Checks() {
		if c.ID == CheckID && (c.NeedsAWS || c.Mode != registry.Shadow || c.Class != 16) {
			t.Fatalf("got %+v", c)
		}
	}
}

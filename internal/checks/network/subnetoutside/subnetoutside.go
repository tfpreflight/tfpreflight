// Package subnetoutside is the network-subnet-outside-vpc check. It reports a
// subnet whose CIDR block is not inside the CIDR blocks of its VPC, when the
// plan creates both. It is plain arithmetic on the plan: no AWS call.
//
// AWS requires a subnet's range to fall inside the range of its VPC (the "VPC
// CIDR blocks" page of the VPC user guide) and refuses the subnet otherwise.
// The check says nothing when it cannot be sure of the VPC's ranges: a range
// that is unknown, one that comes from an address pool, or a secondary range
// added by something the check cannot trace to this VPC.
package subnetoutside

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/tfpreflight/tfpreflight/internal/checks/network/netplan"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the ID of this check. Every finding ID starts with it.
const CheckID = "network-subnet-outside-vpc"

const docsPage = "https://docs.aws.amazon.com/vpc/latest/userguide/vpc-cidr-blocks.html"

func init() {
	registry.Register(registry.Check{ID: CheckID, Class: 16, Mode: registry.Shadow, Run: run})
}

func run(_ context.Context, in registry.Input) ([]model.Finding, error) {
	return Findings(netplan.Parse(in.Changes, in.PlanJSON)), nil
}

// Findings returns a finding for each subnet outside its VPC.
func Findings(p *netplan.Plan) []model.Finding {
	ranges, ok := vpcRanges(p)
	if !ok {
		return nil
	}
	var out []model.Finding
	for _, c := range p.Changes() {
		if c.ResourceType != "aws_subnet" || !netplan.Changing(c) {
			continue
		}
		subnet, ok := prefix(c, "cidr_block")
		if !ok || !subnet.Addr().Is4() {
			continue
		}
		vpc, ok := p.Target(c, "vpc_id", "aws_vpc")
		if !ok || !netplan.Unknown(c, "vpc_id") {
			continue
		}
		known, ok := ranges[vpc]
		if !ok || inside(subnet, known) {
			continue
		}
		out = append(out, finding(c, vpc, subnet, known))
	}
	return out
}

// vpcRanges maps each VPC instance whose ranges are fully known to its IPv4
// ranges. It returns false when a secondary range cannot be traced, because
// then no VPC can be trusted.
func vpcRanges(p *netplan.Plan) (map[string][]netip.Prefix, bool) {
	ranges := map[string][]netip.Prefix{}
	for _, c := range p.Changes() {
		if c.ResourceType != "aws_vpc" || !netplan.Changing(c) {
			continue
		}
		if pf, ok := prefix(c, "cidr_block"); ok && pf.Addr().Is4() {
			ranges[c.Address] = []netip.Prefix{pf}
		}
	}
	for _, c := range p.Changes() {
		if c.ResourceType != "aws_vpc_ipv4_cidr_block_association" || c.Action == model.ActionDelete {
			continue
		}
		vpc, ok := p.Target(c, "vpc_id", "aws_vpc")
		if !ok {
			return nil, false
		}
		pf, known := prefix(c, "cidr_block")
		if !known {
			delete(ranges, vpc)
			continue
		}
		if _, tracked := ranges[vpc]; tracked {
			ranges[vpc] = append(ranges[vpc], pf)
		}
	}
	return ranges, true
}

// prefix reads a known CIDR attribute.
func prefix(c model.PlannedChange, attr string) (netip.Prefix, bool) {
	s, ok := netplan.Text(c, attr)
	if !ok {
		return netip.Prefix{}, false
	}
	pf, err := netip.ParsePrefix(s)
	return pf, err == nil
}

// inside reports whether the subnet is within any of the ranges.
func inside(subnet netip.Prefix, ranges []netip.Prefix) bool {
	for _, r := range ranges {
		if r.Bits() <= subnet.Bits() && r.Contains(subnet.Addr()) {
			return true
		}
	}
	return false
}

func finding(c model.PlannedChange, vpc string, subnet netip.Prefix, ranges []netip.Prefix) model.Finding {
	problem := fmt.Sprintf("subnet %s is not inside the range of %s (%v)", subnet, vpc, ranges)
	return model.Finding{
		ID:          CheckID,
		Resource:    c.Address,
		Category:    "network",
		Severity:    model.SeverityWarning,
		Confidence:  model.ConfidenceHigh,
		Title:       "Subnet is outside its VPC's range",
		Details:     []model.Detail{{Label: "subnet", Value: subnet.String()}, {Label: "vpc", Value: vpc}},
		Problem:     problem,
		Explanation: "A subnet's CIDR block must be inside the CIDR blocks of its VPC, or AWS refuses it with InvalidSubnet.Range. Source: " + docsPage,
		Remediation: "Use a subnet range inside the VPC's range, or add a range to the VPC.",
		Brief:       fmt.Sprintf("%s: subnet %s is outside the VPC's range; apply will fail.", c.Address, subnet),
		Next:        "Fix: pick a cidr_block inside the VPC's cidr_block.",
	}
}

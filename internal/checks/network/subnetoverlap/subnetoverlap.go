// Package subnetoverlap is the network-subnet-overlap check. It reports two
// subnets of one VPC whose CIDR blocks overlap. It is plain arithmetic on the
// plan: no AWS call.
//
// AWS refuses a subnet whose range overlaps another subnet in the same VPC
// (InvalidSubnet.Conflict; "Subnets" page of the VPC user guide). Two subnets
// are compared only when the plan shows they are in the same VPC: both name
// the same known VPC ID, or both are written from the same VPC resource.
package subnetoverlap

import (
	"context"
	"fmt"
	"net/netip"
	"sort"

	"github.com/tfpreflight/tfpreflight/internal/checks/network/netplan"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the ID of this check. Every finding ID starts with it.
const CheckID = "network-subnet-overlap"

const docsPage = "https://docs.aws.amazon.com/vpc/latest/userguide/configure-subnets.html"

func init() {
	registry.Register(registry.Check{ID: CheckID, Class: 16, Mode: registry.Shadow, Run: run})
}

func run(_ context.Context, in registry.Input) ([]model.Finding, error) {
	return Findings(netplan.Parse(in.Changes, in.PlanJSON)), nil
}

type subnet struct {
	change model.PlannedChange
	cidr   netip.Prefix
}

// Findings returns a finding for each subnet being created or changed that
// overlaps another subnet of the same VPC.
func Findings(p *netplan.Plan) []model.Finding {
	groups := map[string][]subnet{}
	for _, c := range p.Changes() {
		if c.ResourceType != "aws_subnet" || !netplan.Live(c) {
			continue
		}
		text, ok := netplan.Text(c, "cidr_block")
		if !ok {
			continue
		}
		cidr, err := netip.ParsePrefix(text)
		if err != nil || !cidr.Addr().Is4() {
			continue
		}
		key, ok := p.Group(c, "vpc_id", "aws_vpc")
		if !ok {
			continue
		}
		groups[key] = append(groups[key], subnet{c, cidr.Masked()})
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []model.Finding
	for _, k := range keys {
		out = append(out, overlaps(groups[k])...)
	}
	return out
}

// overlaps returns a finding for each changing subnet that overlaps another.
func overlaps(group []subnet) []model.Finding {
	var out []model.Finding
	for i, a := range group {
		if !netplan.Changing(a.change) {
			continue
		}
		for j, b := range group {
			if i != j && a.cidr.Overlaps(b.cidr) {
				out = append(out, finding(a, b))
				break
			}
		}
	}
	return out
}

func finding(a, b subnet) model.Finding {
	problem := fmt.Sprintf("subnet %s overlaps %s (%s) in the same VPC", a.cidr, b.change.Address, b.cidr)
	return model.Finding{
		ID:          CheckID,
		Resource:    a.change.Address,
		Category:    "network",
		Severity:    model.SeverityWarning,
		Confidence:  model.ConfidenceHigh,
		Title:       "Subnet overlaps another subnet in its VPC",
		Details:     []model.Detail{{Label: "subnet", Value: a.cidr.String()}, {Label: "overlaps", Value: b.change.Address}},
		Problem:     problem,
		Explanation: "Subnets in one VPC cannot overlap. AWS refuses the second one with InvalidSubnet.Conflict. Source: " + docsPage,
		Remediation: "Give each subnet its own range.",
		Brief:       fmt.Sprintf("%s: %s.", a.change.Address, problem),
		Next:        "Fix: change the cidr_block of one of the two subnets.",
	}
}

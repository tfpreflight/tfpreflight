// Package sgduplicate is the network-sg-rule-duplicate check. It reports two
// security group rules in one plan that allow the same thing: same group, same
// direction, same protocol and ports, and one source in common. It is plain
// comparison on the plan: no AWS call.
//
// AWS refuses the second rule with InvalidPermission.Duplicate. The check
// reads aws_security_group_rule and the aws_vpc_security_group_ingress_rule
// and egress_rule resources. Two rules are compared only when the plan shows
// they belong to the same group. A rule with an unknown source or port is
// left out.
package sgduplicate

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/tfpreflight/tfpreflight/internal/checks/network/netplan"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the ID of this check. Every finding ID starts with it.
const CheckID = "network-sg-rule-duplicate"

const docsPage = "https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AuthorizeSecurityGroupIngress.html"

func init() {
	registry.Register(registry.Check{ID: CheckID, Class: 16, Mode: registry.Shadow, Run: run})
}

func run(_ context.Context, in registry.Input) ([]model.Finding, error) {
	return Findings(netplan.Parse(in.Changes, in.PlanJSON)), nil
}

// rule is one rule reduced to what AWS compares: a group, a direction, a
// protocol, ports and a set of sources.
type rule struct {
	change  model.PlannedChange
	prefix  string
	sources map[string]bool
}

// protocols maps the names the provider accepts to the number AWS stores.
var protocols = map[string]string{"all": "-1", "tcp": "6", "udp": "17", "icmp": "1", "icmpv6": "58"}

// Findings returns a finding for each rule being created or changed that
// repeats another rule of the plan.
func Findings(p *netplan.Plan) []model.Finding {
	var rules []rule
	for _, c := range p.Changes() {
		if !netplan.Live(c) {
			continue
		}
		if r, ok := read(p, c); ok {
			rules = append(rules, r)
		}
	}
	var out []model.Finding
	for i, a := range rules {
		if !netplan.Changing(a.change) {
			continue
		}
		for j, b := range rules {
			if shared := sharedSource(a, b); i != j && a.prefix == b.prefix && shared != "" {
				out = append(out, finding(a, b, shared))
				break
			}
		}
	}
	return out
}

// sharedSource returns a source both rules have, or "".
func sharedSource(a, b rule) string {
	var common []string
	for s := range a.sources {
		if b.sources[s] {
			common = append(common, s)
		}
	}
	sort.Strings(common)
	if len(common) == 0 {
		return ""
	}
	return common[0]
}

// read reduces a change to a rule, or says it cannot be compared.
func read(p *netplan.Plan, c model.PlannedChange) (rule, bool) {
	var direction string
	var sources map[string]bool
	var ok bool
	switch c.ResourceType {
	case "aws_security_group_rule":
		direction, _ = netplan.Text(c, "type")
		sources, ok = classicSources(p, c)
	case "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule":
		direction = strings.TrimSuffix(strings.TrimPrefix(c.ResourceType, "aws_vpc_security_group_"), "_rule")
		sources, ok = modernSources(p, c)
	default:
		return rule{}, false
	}
	group, groupOK := p.Group(c, "security_group_id", "aws_security_group")
	proto, ports, portsOK := protocolAndPorts(c)
	if !ok || !groupOK || !portsOK || len(sources) == 0 || (direction != "ingress" && direction != "egress") {
		return rule{}, false
	}
	return rule{change: c, prefix: strings.Join([]string{group, direction, proto, ports}, "|"), sources: sources}, true
}

// protocolAndPorts returns the protocol and port range of a rule. Ports do not
// matter for "all protocols", so they are left out there.
func protocolAndPorts(c model.PlannedChange) (proto, ports string, ok bool) {
	name, hasName := netplan.Text(c, "protocol")
	if !hasName {
		name, hasName = netplan.Text(c, "ip_protocol")
	}
	if !hasName {
		return "", "", false
	}
	name = strings.ToLower(name)
	if n, mapped := protocols[name]; mapped {
		name = n
	}
	if name == "-1" {
		return name, "", true
	}
	from, okFrom := netplan.Number(c, "from_port")
	to, okTo := netplan.Number(c, "to_port")
	return name, fmt.Sprintf("%d-%d", from, to), okFrom && okTo
}

// classicSources reads the sources of an aws_security_group_rule.
func classicSources(p *netplan.Plan, c model.PlannedChange) (map[string]bool, bool) {
	out := map[string]bool{}
	for attr, kind := range map[string]string{"cidr_blocks": "cidr", "ipv6_cidr_blocks": "cidr", "prefix_list_ids": "pl"} {
		list, ok := netplan.List(c, attr)
		if !ok {
			return nil, false
		}
		for _, s := range list {
			out[kind+":"+normalize(s)] = true
		}
	}
	if after, ok := c.After.(map[string]any); ok && after["self"] == true {
		out["self"] = true
	}
	return withGroupSource(p, c, "source_security_group_id", out)
}

// modernSources reads the source of an ingress or egress rule resource.
func modernSources(p *netplan.Plan, c model.PlannedChange) (map[string]bool, bool) {
	out := map[string]bool{}
	for attr, kind := range map[string]string{"cidr_ipv4": "cidr", "cidr_ipv6": "cidr", "prefix_list_id": "pl"} {
		if netplan.Unknown(c, attr) {
			return nil, false
		}
		if s, ok := netplan.Text(c, attr); ok {
			out[kind+":"+normalize(s)] = true
		}
	}
	return withGroupSource(p, c, "referenced_security_group_id", out)
}

// withGroupSource adds a security group source, known or traced, to out.
func withGroupSource(p *netplan.Plan, c model.PlannedChange, attr string, out map[string]bool) (map[string]bool, bool) {
	if configured, known := p.Configured(c, attr); known && !configured && netplan.Unknown(c, attr) {
		// The provider fills in a value nobody set, so unknown here means "none".
		return out, true
	}
	if _, ok := netplan.Text(c, attr); ok || netplan.Unknown(c, attr) {
		key, ok := p.Group(c, attr, "aws_security_group")
		if !ok {
			return nil, false
		}
		out["sg:"+key] = true
	}
	return out, true
}

// normalize writes a CIDR block in its masked form, so 10.0.0.1/24 and
// 10.0.0.0/24 match. Text that is not a CIDR block stays as it is.
func normalize(s string) string {
	if pf, err := netip.ParsePrefix(s); err == nil {
		return pf.Masked().String()
	}
	return s
}

func finding(a, b rule, source string) model.Finding {
	problem := fmt.Sprintf("the rule repeats %s (same group, direction, protocol, ports and source %s)", b.change.Address, source)
	return model.Finding{
		ID:          CheckID,
		Resource:    a.change.Address,
		Category:    "network",
		Severity:    model.SeverityWarning,
		Confidence:  model.ConfidenceHigh,
		Title:       "Security group rule repeats another rule in the plan",
		Details:     []model.Detail{{Label: "repeats", Value: b.change.Address}, {Label: "source", Value: source}},
		Problem:     problem,
		Explanation: "AWS refuses a rule that already exists in the group, with InvalidPermission.Duplicate. Source: " + docsPage,
		Remediation: "Remove one of the two rules, or merge them.",
		Brief:       fmt.Sprintf("%s: %s.", a.change.Address, problem),
		Next:        "Fix: remove one of the two rules.",
	}
}

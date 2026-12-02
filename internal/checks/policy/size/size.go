// Package size is the policy-size check. It counts the characters of IAM
// policy documents in the plan and reports one that is over the IAM limit,
// using only the document: no AWS call.
//
// The limits come from the "IAM and AWS STS quotas" page of the IAM user
// guide. IAM does not count white space, so this check does not either, and
// it counts the lowest number IAM could use. A policy this check reports is
// over the limit by any way of counting. The limits for a user's, group's and
// role's inline policies cover all of that entity's inline policies together,
// so one policy over the limit is enough to fail. The check reads a document
// only when the plan knows it.
package size

import (
	"context"
	"fmt"

	"github.com/tfpreflight/tfpreflight/internal/checks/policy/policydoc"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the ID of this check. Every finding ID starts with it.
const CheckID = "policy-size"

// docsPage is where the limits are written down.
const docsPage = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html"

func init() {
	registry.Register(registry.Check{ID: CheckID, Class: 14, Mode: registry.Shadow, Run: run})
}

func run(_ context.Context, in registry.Input) ([]model.Finding, error) {
	return Findings(policydoc.Collect(in.Changes)), nil
}

// Findings returns a finding for each document over its limit.
func Findings(docs []policydoc.Doc) []model.Finding {
	var out []model.Finding
	for _, d := range docs {
		if d.Limit == 0 {
			continue
		}
		if n := policydoc.SizeWithoutSpace(d.Text); n > d.Limit {
			out = append(out, finding(d, n))
		}
	}
	return out
}

// finding turns one oversize document into a finding.
func finding(d policydoc.Doc, n int) model.Finding {
	problem := fmt.Sprintf("the policy has %d characters without white space, over %s", n, d.LimitName)
	return model.Finding{
		ID:          CheckID + ".too-large",
		Resource:    d.Address,
		Category:    "policy-document",
		Severity:    model.SeverityWarning,
		Confidence:  model.ConfidenceHigh,
		Title:       "Policy document is larger than IAM allows",
		Details:     []model.Detail{{Label: "attribute", Value: d.Attribute}, {Label: "characters", Value: fmt.Sprint(n)}, {Label: "limit", Value: fmt.Sprint(d.Limit)}},
		Problem:     problem,
		Explanation: "IAM refuses a policy over its size limit. White space is not counted. Source: " + docsPage,
		Remediation: "Shorten the policy, or split it into more than one policy.",
		Brief:       fmt.Sprintf("%s in %s is too large: %s.", d.Attribute, d.Address, problem),
		Next:        "Fix: shorten " + d.Attribute + " or split it into more than one policy.",
	}
}

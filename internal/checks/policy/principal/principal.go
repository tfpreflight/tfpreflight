// Package principal is the policy-principal check. It reads the Principal
// element of policy documents in the plan and reports a value that IAM
// refuses, using only the document: no AWS call.
//
// The rules come from the "Principal" page of the IAM user guide. The check
// looks at the AWS principals only. It does not say whether an account or a
// role exists, because that needs an AWS call. It reads a document only when
// the plan knows it.
package principal

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/tfpreflight/tfpreflight/internal/checks/policy/policydoc"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the ID of this check. Every finding ID starts with it.
const CheckID = "policy-principal"

// docsPage is where the Principal rules are written down.
const docsPage = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html"

var (
	accountID = regexp.MustCompile(`^[0-9]{12}$`)
	// uniqueID is the form of an IAM unique ID, which this check lets through.
	uniqueID = regexp.MustCompile(`^A[A-Z0-9]{16,}$`)
)

// knownKeys are the keys the grammar allows in a Principal object.
var knownKeys = map[string]bool{"AWS": true, "Federated": true, "Service": true, "CanonicalUser": true}

func init() {
	registry.Register(registry.Check{ID: CheckID, Class: 14, Mode: registry.Shadow, Run: run})
}

func run(_ context.Context, in registry.Input) ([]model.Finding, error) {
	return Findings(policydoc.Collect(in.Changes)), nil
}

// Findings judges documents and returns a finding for each bad principal.
func Findings(docs []policydoc.Doc) []model.Finding {
	var out []model.Finding
	for _, d := range docs {
		if d.Parsed == nil || d.Kind == policydoc.Identity {
			continue
		}
		for _, st := range policydoc.Statements(d.Parsed) {
			for _, key := range []string{"Principal", "NotPrincipal"} {
				for _, reason := range badValues(st[key]) {
					out = append(out, finding(d, key, reason))
				}
			}
		}
	}
	return out
}

// badValues returns why a Principal value is refused, one string for each
// bad part. A missing Principal is the structure check's job, not this one's.
func badValues(v any) []string {
	switch p := v.(type) {
	case nil:
		return nil
	case string:
		if p != "*" {
			return []string{fmt.Sprintf("%q is not allowed: a Principal that is a string must be \"*\"", p)}
		}
	case map[string]any:
		return badMap(p)
	}
	return nil
}

// badMap checks the keys and the AWS values of a Principal object.
func badMap(p map[string]any) []string {
	keys := make([]string, 0, len(p))
	for k := range p {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		if !knownKeys[k] {
			out = append(out, fmt.Sprintf("%q is not a Principal type; use AWS, Federated, Service or CanonicalUser", k))
			continue
		}
		if k != "AWS" {
			continue
		}
		for _, s := range policydoc.Strings(p[k]) {
			if reason := badAWSValue(s); reason != "" {
				out = append(out, reason)
			}
		}
	}
	return out
}

// badAWSValue says why one AWS principal is refused, or returns "".
func badAWSValue(s string) string {
	switch {
	case s == "*" || accountID.MatchString(s) || uniqueID.MatchString(s):
		return ""
	case strings.HasPrefix(s, "arn:"):
		if strings.ContainsAny(s, "*?") {
			return fmt.Sprintf("%q uses a wildcard; a wildcard cannot match part of a principal ARN", s)
		}
		return ""
	}
	return fmt.Sprintf("%q is not an account ID, an ARN or \"*\"", s)
}

// finding turns one bad principal into a finding.
func finding(d policydoc.Doc, key, reason string) model.Finding {
	return model.Finding{
		ID:          CheckID + ".invalid",
		Resource:    d.Address,
		Category:    "policy-document",
		Severity:    model.SeverityWarning,
		Confidence:  model.ConfidenceHigh,
		Title:       "Policy document has a Principal IAM refuses",
		Details:     []model.Detail{{Label: "attribute", Value: d.Attribute}, {Label: "element", Value: key}, {Label: "reason", Value: reason}},
		Problem:     reason,
		Explanation: "A Principal must follow the IAM rules, or the policy is refused as an invalid principal. Source: " + docsPage,
		Remediation: "Use an account ID, a full ARN, a service name or \"*\".",
		Brief:       fmt.Sprintf("%s in %s has an invalid %s: %s.", d.Attribute, d.Address, key, reason),
		Next:        "Fix: change the " + key + " in " + d.Attribute + ".",
	}
}

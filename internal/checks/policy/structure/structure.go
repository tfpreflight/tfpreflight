// Package structure is the policy-structure check. It reads policy documents
// in the plan and reports a shape that IAM refuses, using only the document:
// no AWS call.
//
// Every rule comes from the "Policy grammar" page of the IAM user guide. Terraform
// and the provider already refuse text that is not valid JSON, so this check
// does not look at syntax. It reads a document only when the plan knows it.
package structure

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
const CheckID = "policy-structure"

// docsPage is where the grammar is written down.
const docsPage = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_grammar.html"

// sidPattern is what IAM allows in a Sid.
var sidPattern = regexp.MustCompile(`^[A-Za-z0-9]*$`)

func init() {
	registry.Register(registry.Check{ID: CheckID, Class: 14, Mode: registry.Shadow, Run: run})
}

// problem is one broken rule in one document.
type problem struct {
	rule   string
	text   string
	detail string
}

func run(_ context.Context, in registry.Input) ([]model.Finding, error) {
	return Findings(policydoc.Collect(in.Changes)), nil
}

// Findings judges documents and returns a finding for each broken rule.
func Findings(docs []policydoc.Doc) []model.Finding {
	var out []model.Finding
	for _, d := range docs {
		if d.Parsed == nil {
			continue
		}
		for _, p := range problems(d) {
			out = append(out, finding(d, p))
		}
	}
	return out
}

// problems lists the rules a document breaks, in a fixed order.
func problems(d policydoc.Doc) []problem {
	var out []problem
	if v, ok := d.Parsed["Version"]; ok {
		if s, isString := v.(string); !isString || (s != "2012-10-17" && s != "2008-10-17") {
			out = append(out, problem{"version", "Version is not 2012-10-17 or 2008-10-17", fmt.Sprint(v)})
		}
	}
	if _, ok := d.Parsed["Statement"]; !ok {
		return append(out, problem{"statement-missing", "the policy has no Statement", ""})
	}
	sids := map[string]int{}
	for _, st := range policydoc.Statements(d.Parsed) {
		out = append(out, statementProblems(d, st)...)
		if sid, ok := st["Sid"].(string); ok && d.Kind != policydoc.Resource {
			sids[sid]++
		}
	}
	return append(out, sidProblems(sids)...)
}

// statementProblems lists the rules one statement breaks.
func statementProblems(d policydoc.Doc, st map[string]any) []problem {
	out := actionProblems(st)
	out = append(out, principalProblems(d, st)...)
	if _, ok := st["Effect"]; !ok || !validEffect(st["Effect"]) {
		out = append(out, problem{"effect", "Effect is missing or is not Allow or Deny", fmt.Sprint(st["Effect"])})
	}
	if d.Kind == policydoc.Identity && !has(st, "Resource", "NotResource") {
		out = append(out, problem{"resource-missing", "a statement in a policy attached to a user, group or role needs a Resource", ""})
	}
	if sid, ok := st["Sid"].(string); ok && d.Kind != policydoc.Resource && !sidPattern.MatchString(sid) {
		out = append(out, problem{"sid-characters", "an IAM Sid can only hold letters and digits", sid})
	}
	return out
}

// validEffect reports whether a value is Allow or Deny. Letter case is not
// judged, because the grammar page does not say if IAM minds it.
func validEffect(v any) bool {
	e, ok := v.(string)
	return ok && (strings.EqualFold(e, "Allow") || strings.EqualFold(e, "Deny"))
}

// has reports whether the statement has any of the keys.
func has(st map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := st[k]; ok {
			return true
		}
	}
	return false
}

// actionProblems lists the rules a statement breaks about its actions.
func actionProblems(st map[string]any) []problem {
	var out []problem
	if has(st, "Action") == has(st, "NotAction") {
		out = append(out, problem{"action-missing", "a statement needs exactly one of Action and NotAction", ""})
	}
	for _, key := range []string{"Action", "NotAction"} {
		for _, a := range policydoc.Strings(st[key]) {
			if a != "*" && !strings.Contains(a, ":") {
				out = append(out, problem{"action-format", "an action must be a service name, a colon and an action name", a})
			}
		}
	}
	return out
}

// principalProblems lists the rules a statement breaks about its principal.
func principalProblems(d policydoc.Doc, st map[string]any) []problem {
	hasPrincipal := has(st, "Principal", "NotPrincipal")
	switch {
	case d.Kind == policydoc.Identity && hasPrincipal:
		return []problem{{"principal-in-identity-policy", "a policy attached to a user, group or role must not have a Principal", ""}}
	case d.Kind != policydoc.Identity && !hasPrincipal:
		return []problem{{"principal-missing", "a statement in a trust or resource policy needs a Principal", ""}}
	}
	return nil
}

// sidProblems reports each Sid used twice, in sorted order.
func sidProblems(sids map[string]int) []problem {
	var dup []string
	for sid, n := range sids {
		if n > 1 && sid != "" {
			dup = append(dup, sid)
		}
	}
	sort.Strings(dup)
	var out []problem
	for _, sid := range dup {
		out = append(out, problem{"sid-duplicate", "two statements have the same Sid", sid})
	}
	return out
}

// finding turns one broken rule into a finding.
func finding(d policydoc.Doc, p problem) model.Finding {
	detail := []model.Detail{{Label: "attribute", Value: d.Attribute}, {Label: "rule", Value: p.text}}
	brief := fmt.Sprintf("%s in %s: %s.", d.Attribute, d.Address, p.text)
	if p.detail != "" {
		detail = append(detail, model.Detail{Label: "value", Value: p.detail})
		brief = fmt.Sprintf("%s in %s: %s (%s).", d.Attribute, d.Address, p.text, p.detail)
	}
	return model.Finding{
		ID:          CheckID + "." + p.rule,
		Resource:    d.Address,
		Category:    "policy-document",
		Severity:    model.SeverityWarning,
		Confidence:  model.ConfidenceHigh,
		Title:       "Policy document has a shape IAM refuses",
		Details:     detail,
		Problem:     p.text,
		Explanation: "The IAM policy grammar says " + p.text + ". Apply is expected to fail with a malformed policy error. Source: " + docsPage,
		Remediation: "Change the policy so it follows the grammar.",
		Brief:       brief,
		Next:        "Fix: change " + d.Attribute + " so it follows the IAM policy grammar.",
	}
}

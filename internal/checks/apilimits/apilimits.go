package apilimits

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the ID of this check. Every finding's ID starts with it.
const CheckID = "aws.api-input-limits"

func init() {
	registry.Register(registry.Check{
		ID:       CheckID,
		Class:    20,
		Mode:     registry.Shadow,
		NeedsAWS: false,
		Run:      run,
	})
}

func run(_ context.Context, in registry.Input) ([]model.Finding, error) {
	limits, err := load(in.RulesVersion)
	if err != nil {
		return nil, err
	}
	if limits == nil {
		return nil, nil
	}
	return check(limits, in.Changes), nil
}

// check compares every planned change with the limits.
func check(limits table, changes []model.PlannedChange) []model.Finding {
	var findings []model.Finding
	for _, change := range changes {
		if change.Action != model.ActionCreate && change.Action != model.ActionUpdate && change.Action != model.ActionReplace {
			continue
		}
		findings = append(findings, checkChange(limits[change.ResourceType], change)...)
	}
	return findings
}

// checkChange compares one planned change with its resource's limits.
func checkChange(attributes map[string]*limit, change model.PlannedChange) []model.Finding {
	after, ok := change.After.(map[string]any)
	if !ok || attributes == nil {
		return nil
	}
	names := make([]string, 0, len(attributes))
	for name := range attributes {
		names = append(names, name)
	}
	sort.Strings(names)
	var findings []model.Finding
	for _, name := range names {
		value, present := after[name]
		if !present || unknown(change.AfterUnknown, name) || unchanged(change, name, value) {
			continue
		}
		if problems := violations(attributes[name], value); len(problems) > 0 {
			findings = append(findings, finding(change, name, attributes[name], problems))
		}
	}
	return findings
}

// unchanged reports an update that leaves the value as it was. Such a value
// cannot start to fail.
func unchanged(change model.PlannedChange, name string, value any) bool {
	if change.Action != model.ActionUpdate {
		return false
	}
	before, ok := change.Before.(map[string]any)
	return ok && same(before[name], value)
}

func unknown(afterUnknown any, name string) bool {
	m, ok := afterUnknown.(map[string]any)
	if !ok {
		return false
	}
	flag, _ := m[name].(bool)
	return flag
}

func same(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// problem is one way a value breaks a limit.
type problem struct {
	Kind   string // too-short, too-long, bad-pattern, not-allowed, too-small, too-large
	Detail string
}

// violations lists how a value breaks the limit. It reports nothing for a
// value it cannot judge: null, empty, or a type that does not fit the limit.
func violations(l *limit, value any) []problem {
	switch v := value.(type) {
	case string:
		if v == "" {
			// The provider does not send an empty string, so it cannot fail.
			return nil
		}
		return stringProblems(l, v)
	case float64:
		return numberProblems(l, v)
	}
	return nil
}

func stringProblems(l *limit, v string) []problem {
	var out []problem
	length := utf8.RuneCountInString(v)
	if l.MinLength != nil && length < *l.MinLength {
		out = append(out, problem{"too-short", fmt.Sprintf("is %d characters; AWS needs at least %d", length, *l.MinLength)})
	}
	if l.MaxLength != nil && length > *l.MaxLength {
		out = append(out, problem{"too-long", fmt.Sprintf("is %d characters; AWS allows at most %d", length, *l.MaxLength)})
	}
	if l.pattern != nil && !l.pattern.MatchString(v) {
		out = append(out, problem{"bad-pattern", "does not match the pattern AWS gives: " + l.Pattern})
	}
	if len(l.Enum) > 0 && !slices.Contains(l.Enum, v) {
		out = append(out, problem{"not-allowed", "is not one of the values the AWS model lists: " + strings.Join(l.Enum, ", ")})
	}
	return out
}

func numberProblems(l *limit, v float64) []problem {
	var out []problem
	if l.Min != nil && v < float64(*l.Min) {
		out = append(out, problem{"too-small", fmt.Sprintf("is %v; AWS needs at least %d", v, *l.Min)})
	}
	if l.Max != nil && v > float64(*l.Max) {
		out = append(out, problem{"too-large", fmt.Sprintf("is %v; AWS allows at most %d", v, *l.Max)})
	}
	return out
}

// finding builds one finding for an attribute. It never quotes the value: an
// attribute can hold a secret, and the length or the rule says enough.
func finding(change model.PlannedChange, attribute string, l *limit, problems []problem) model.Finding {
	details := []model.Detail{{Label: "Attribute", Value: attribute}}
	var reasons []string
	for _, p := range problems {
		reasons = append(reasons, p.Detail)
		details = append(details, model.Detail{Label: "Problem", Value: p.Kind + ": " + p.Detail})
	}
	confidence := model.ConfidenceMedium
	notes := []string{}
	if slices.ContainsFunc(problems, func(p problem) bool { return p.Kind == "not-allowed" }) {
		// AWS adds values over time, so a list read from a model can be old.
		confidence = model.ConfidenceLow
		notes = append(notes, "The AWS model's list of values can be older than the service. Check the AWS documentation before changing the value.")
	}
	return model.Finding{
		ID:         CheckID + "." + problems[0].Kind,
		Provider:   string(model.NormalizeProvider(change.ProviderName)),
		Resource:   change.Address,
		Category:   "api-input",
		Severity:   model.SeverityWarning,
		Confidence: confidence,
		Title:      "A value is outside what the AWS API accepts.",
		Details:    details,
		Operation:  l.Service + ":" + l.Operation,
		Problem:    attribute + " " + reasons[0],
		Reason:     "AWS's own API model limits this input, and the Terraform provider does not check it, so plan passes and apply is likely to fail.",
		Brief:      fmt.Sprintf("%s %s.", attribute, reasons[0]),
		Next:       "Fix: change " + attribute + " to a value the AWS API accepts.",
		Notes:      notes,
	}
}

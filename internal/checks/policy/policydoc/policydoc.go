// Package policydoc finds the policy documents in a plan and reads them. The
// policy checks share it, so each check only has to judge a document.
//
// A document is read only when the plan knows its text. Terraform leaves a
// policy unknown when any part of it comes from a resource made in the same
// plan. An unknown policy is never read and never judged.
package policydoc

import (
	"encoding/json"
	"strings"
	"unicode"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

// Kind says what sort of policy a document is. The rules differ by kind.
type Kind int

// The kinds of policy document.
const (
	// Identity is attached to a user, group, role or managed policy. It must
	// not name a principal.
	Identity Kind = iota
	// Trust says who can assume a role. It must name a principal.
	Trust
	// Resource is attached to a resource such as a bucket or a queue. It must
	// name a principal.
	Resource
)

// Doc is one policy document found in a plan.
type Doc struct {
	// Address is the Terraform address of the resource.
	Address string
	// ResourceType is the Terraform type, for example aws_iam_policy.
	ResourceType string
	// Attribute is where the document sits, for example "policy".
	Attribute string
	Kind      Kind
	// Text is the document as written.
	Text string
	// Parsed is the document when it is a JSON object. It is nil when the
	// text is not one.
	Parsed map[string]any
	// Limit is the most non-space characters AWS accepts in this document. It
	// is 0 when no limit is known. LimitName says where the limit comes from.
	Limit     int
	LimitName string
}

// target is an attribute that holds a policy document.
type target struct {
	resource  string
	attribute string
	// block is set when the policy sits in a list of nested blocks.
	block     string
	kind      Kind
	limit     int
	limitName string
}

// The IAM size limits are the "IAM and AWS STS quotas" page. A trust policy
// can be raised by request to 8,192, so only that top value is a limit.
var targets = []target{
	{"aws_iam_policy", "policy", "", Identity, 6144, "the 6,144 character limit of a managed policy"},
	{"aws_iam_role_policy", "policy", "", Identity, 10240, "the 10,240 character limit of a role's inline policies"},
	{"aws_iam_user_policy", "policy", "", Identity, 2048, "the 2,048 character limit of a user's inline policies"},
	{"aws_iam_group_policy", "policy", "", Identity, 5120, "the 5,120 character limit of a group's inline policies"},
	{"aws_iam_role", "inline_policy", "policy", Identity, 10240, "the 10,240 character limit of a role's inline policies"},
	{"aws_iam_role", "assume_role_policy", "", Trust, 8192, "the 8,192 character limit of a role trust policy, even after a quota increase"},
	{"aws_s3_bucket_policy", "policy", "", Resource, 0, ""},
	{"aws_s3_bucket", "policy", "", Resource, 0, ""},
	{"aws_sqs_queue_policy", "policy", "", Resource, 0, ""},
	{"aws_sqs_queue", "policy", "", Resource, 0, ""},
	{"aws_sns_topic_policy", "policy", "", Resource, 0, ""},
	{"aws_sns_topic", "policy", "", Resource, 0, ""},
	{"aws_kms_key", "policy", "", Resource, 0, ""},
	{"aws_kms_key_policy", "policy", "", Resource, 0, ""},
	{"aws_ecr_repository_policy", "policy", "", Resource, 0, ""},
	{"aws_secretsmanager_secret_policy", "policy", "", Resource, 0, ""},
}

// Collect returns every policy document in the plan whose text is known. It
// skips resources that are being deleted or are unchanged.
func Collect(changes []model.PlannedChange) []Doc {
	var docs []Doc
	for _, c := range changes {
		if c.Action != model.ActionCreate && c.Action != model.ActionUpdate && c.Action != model.ActionReplace {
			continue
		}
		after, ok := c.After.(map[string]any)
		if !ok {
			continue
		}
		unknown, _ := c.AfterUnknown.(map[string]any)
		for _, t := range targets {
			if t.resource != c.ResourceType {
				continue
			}
			docs = append(docs, t.docs(c, after, unknown)...)
		}
	}
	return docs
}

// docs returns the known documents the target holds in one change.
func (t target) docs(c model.PlannedChange, after, unknown map[string]any) []Doc {
	if t.block == "" {
		return t.one(c, after[t.attribute], unknown[t.attribute], t.attribute)
	}
	blocks, _ := after[t.attribute].([]any)
	unknownBlocks, _ := unknown[t.attribute].([]any)
	var out []Doc
	for i, b := range blocks {
		block, ok := b.(map[string]any)
		if !ok {
			continue
		}
		var flag any
		if i < len(unknownBlocks) {
			if u, ok := unknownBlocks[i].(map[string]any); ok {
				flag = u[t.block]
			}
		}
		out = append(out, t.one(c, block[t.block], flag, t.attribute+"."+t.block)...)
	}
	return out
}

// one builds the document for one value, or nothing when the value is not a
// known, non-empty string.
func (t target) one(c model.PlannedChange, value, unknownFlag any, name string) []Doc {
	if flag, _ := unknownFlag.(bool); flag {
		return nil
	}
	text, ok := value.(string)
	if !ok || strings.TrimSpace(text) == "" {
		return nil
	}
	doc := Doc{
		Address: c.Address, ResourceType: c.ResourceType, Attribute: name,
		Kind: t.kind, Text: text, Limit: t.limit, LimitName: t.limitName,
	}
	var parsed map[string]any
	if json.Unmarshal([]byte(text), &parsed) == nil {
		doc.Parsed = parsed
	}
	return []Doc{doc}
}

// Statements returns the statements of a parsed document. A single statement
// object counts as a list of one. Anything that is not an object is dropped.
func Statements(parsed map[string]any) []map[string]any {
	var out []map[string]any
	switch s := parsed["Statement"].(type) {
	case map[string]any:
		out = append(out, s)
	case []any:
		for _, item := range s {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
	}
	return out
}

// Strings returns the strings in a value that is a string or a list of
// strings. Other items are dropped.
func Strings(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, item := range x {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// SizeWithoutSpace counts the characters of a document, leaving out every
// space character. IAM does not count white space, and it is not clear if that
// includes spaces inside strings, so this is the lowest count IAM could use.
func SizeWithoutSpace(text string) int {
	n := 0
	for _, r := range text {
		if !unicode.IsSpace(r) {
			n++
		}
	}
	return n
}

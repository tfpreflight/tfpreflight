// Package planattr reads literal values out of a planned change for the state
// checks. A value counts only when the plan states it outright. A value that is
// unknown until apply, or that comes from a resource this plan creates, is
// never returned, because the thing it names does not exist yet.
package planattr

import (
	"strconv"
	"strings"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

// Literal is one string the plan states outright.
type Literal struct {
	// Path is where it was found, with list positions filled in, for example
	// "root_block_device.0.kms_key_id".
	Path string
	// Value is the string.
	Value string
	// Changed is true when the resource is new, or the value differs from the
	// one before the change. An unchanged value is not sent to AWS again.
	Changed bool
}

// Strings returns the literal strings at path in the change's planned values.
// A path is dot-separated. A "*" step matches every item of a list. A step that
// meets a list of one object may name the field directly, as the plan JSON
// shows nested blocks as lists.
func Strings(change model.PlannedChange, path string) []Literal {
	if change.Action == model.ActionDelete || change.Action == model.ActionNoOp {
		return nil
	}
	steps := strings.Split(path, ".")
	if change.CreatedHere[steps[0]] {
		return nil
	}
	isNew := change.Action == model.ActionCreate || change.Action == model.ActionReplace
	var out []Literal
	walk(change.After, change.Before, change.AfterUnknown, steps, "", isNew, &out)
	return out
}

// walk follows steps through the new value, its old value and the unknown map
// together, so a value is dropped when the plan marks it unknown.
func walk(after, before, unknown any, steps []string, at string, isNew bool, out *[]Literal) {
	if unknown == true || after == nil {
		return
	}
	if len(steps) == 0 {
		s, ok := after.(string)
		if !ok || s == "" {
			return
		}
		old, _ := before.(string)
		*out = append(*out, Literal{Path: at, Value: s, Changed: isNew || old != s})
		return
	}
	step := steps[0]
	switch node := after.(type) {
	case map[string]any:
		walk(node[step], index(before, step), index(unknown, step), steps[1:], join(at, step), isNew, out)
	case []any:
		if step == "*" {
			for i, item := range node {
				walk(item, at2(before, i), at2(unknown, i), steps[1:], join(at, strconv.Itoa(i)), isNew, out)
			}
			return
		}
		// The plan shows a nested block as a list, so a field name here means
		// every item of the list.
		for i, item := range node {
			walk(item, at2(before, i), at2(unknown, i), steps, join(at, strconv.Itoa(i)), isNew, out)
		}
	}
}

func index(node any, key string) any {
	if m, ok := node.(map[string]any); ok {
		return m[key]
	}
	return nil
}

func at2(node any, i int) any {
	if l, ok := node.([]any); ok && i < len(l) {
		return l[i]
	}
	return nil
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "." + b
}

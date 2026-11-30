// Package netplan reads the parts of a plan that the network checks share:
// which planned resource an attribute points to.
//
// Terraform leaves an attribute such as a subnet's vpc_id unknown when the VPC
// is made in the same plan. The plan's configuration still says which resource
// the attribute was written from. This package follows that reference, and
// only when it is sure: it gives no answer when the expression could point to
// more than one resource, or to anything that is not that one resource.
package netplan

import (
	"encoding/json"
	"strings"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

// Plan is a plan read for reference lookups.
type Plan struct {
	changes   []model.PlannedChange
	instances map[string]model.PlannedChange
	// refs maps a configuration key to attribute name to references.
	refs map[string]map[string][]string
}

// Parse reads the changes and, when it can, the references in the plan JSON.
// A plan JSON that cannot be read leaves every reference lookup empty.
func Parse(changes []model.PlannedChange, planJSON []byte) *Plan {
	p := &Plan{changes: changes, instances: map[string]model.PlannedChange{}, refs: map[string]map[string][]string{}}
	for _, c := range changes {
		p.instances[c.Address] = c
	}
	var doc struct {
		Configuration struct {
			RootModule configModule `json:"root_module"`
		} `json:"configuration"`
	}
	if json.Unmarshal(planJSON, &doc) == nil {
		p.addModule("", doc.Configuration.RootModule)
	}
	return p
}

type configModule struct {
	Resources []struct {
		Type        string `json:"type"`
		Name        string `json:"name"`
		Mode        string `json:"mode"`
		Expressions map[string]struct {
			References []string `json:"references"`
		} `json:"expressions"`
	} `json:"resources"`
	ModuleCalls map[string]struct {
		Module configModule `json:"module"`
	} `json:"module_calls"`
}

// addModule records the references of a module and of the modules it calls.
func (p *Plan) addModule(path string, m configModule) {
	for _, r := range m.Resources {
		if r.Mode != "" && r.Mode != "managed" {
			continue
		}
		attrs := map[string][]string{}
		for name, e := range r.Expressions {
			attrs[name] = e.References
		}
		p.refs[path+"|"+r.Type+"."+r.Name] = attrs
	}
	for name, call := range m.ModuleCalls {
		p.addModule(path+"module."+name+".", call.Module)
	}
}

// Changes returns the planned changes, in plan order.
func (p *Plan) Changes() []model.PlannedChange { return p.changes }

// Live reports whether a change leaves the resource in place after apply.
func Live(c model.PlannedChange) bool {
	return c.Action == model.ActionCreate || c.Action == model.ActionUpdate ||
		c.Action == model.ActionReplace || c.Action == model.ActionNoOp
}

// Changing reports whether a change creates or updates the resource.
func Changing(c model.PlannedChange) bool {
	return c.Action == model.ActionCreate || c.Action == model.ActionUpdate || c.Action == model.ActionReplace
}

// Text returns a known string attribute of the planned state.
func Text(c model.PlannedChange, attr string) (string, bool) {
	after, ok := c.After.(map[string]any)
	if !ok {
		return "", false
	}
	s, ok := after[attr].(string)
	return s, ok && s != ""
}

// List returns a known list of strings. The second result is false when the
// attribute is unknown or has anything but strings in it. A missing or null
// attribute is an empty list.
func List(c model.PlannedChange, attr string) ([]string, bool) {
	if Unknown(c, attr) {
		return nil, false
	}
	after, ok := c.After.(map[string]any)
	if !ok {
		return nil, false
	}
	switch v := after[attr].(type) {
	case nil:
		return nil, true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// Unknown reports whether the plan marks an attribute, or any part of it, as
// unknown. Anything the check does not understand counts as unknown, so the
// answer errs on the side of saying nothing.
func Unknown(c model.PlannedChange, attr string) bool {
	u, ok := c.AfterUnknown.(map[string]any)
	if !ok {
		return false
	}
	v, present := u[attr]
	return present && hasUnknown(v)
}

// hasUnknown reports whether a value from after_unknown marks anything unknown.
func hasUnknown(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case []any:
		for _, item := range x {
			if hasUnknown(item) {
				return true
			}
		}
		return false
	case map[string]any:
		for _, item := range x {
			if hasUnknown(item) {
				return true
			}
		}
		return false
	}
	return true
}

// Configured reports whether the configuration sets an attribute. The second
// result is false when the plan JSON has no configuration for the resource, in
// which case the first result means nothing.
func (p *Plan) Configured(c model.PlannedChange, attr string) (configured, known bool) {
	module, base := split(c.Address)
	attrs, ok := p.refs[configPath(module)+"|"+base]
	if !ok {
		return false, false
	}
	_, configured = attrs[attr]
	return configured, true
}

// Number returns a known whole number attribute.
func Number(c model.PlannedChange, attr string) (int, bool) {
	after, ok := c.After.(map[string]any)
	if !ok {
		return 0, false
	}
	f, ok := after[attr].(float64)
	return int(f), ok && f == float64(int(f))
}

// Group names the thing an attribute points to, so two resources with the
// same answer point to the same thing. A known value is its own answer. An
// unknown value is the one planned resource of type want that the expression
// is written from. The second result is false when neither is certain.
func (p *Plan) Group(c model.PlannedChange, attr, want string) (string, bool) {
	if s, ok := Text(c, attr); ok {
		return "id:" + s, true
	}
	if !Unknown(c, attr) {
		return "", false
	}
	addr, ok := p.Target(c, attr, want)
	return "res:" + addr, ok
}

// Target returns the address of the one planned resource of type want that
// the unknown attribute of c is written from.
func (p *Plan) Target(c model.PlannedChange, attr, want string) (string, bool) {
	module, base := split(c.Address)
	refs, ok := p.refs[configPath(module)+"|"+base][attr]
	if !ok || len(refs) == 0 {
		return "", false
	}
	prefix := module
	if prefix != "" {
		prefix += "."
	}
	exact, loose := map[string]bool{}, map[string]bool{}
	for _, ref := range refs {
		if ref == "count.index" || ref == "count" || strings.HasPrefix(ref, "each.") {
			continue
		}
		tokens := tokenize(ref)
		if len(tokens) < 2 || tokens[0] != want {
			return "", false
		}
		if strings.Contains(tokens[1], "[") {
			exact[prefix+want+"."+tokens[1]] = true
		} else {
			p.addInstances(loose, prefix+want+"."+tokens[1], want)
		}
	}
	// A reference with an index is the precise one. The plain name is only
	// listed next to it, so it is ignored then.
	found := loose
	if len(exact) > 0 {
		found = p.livingOnly(exact)
		if len(found) != len(exact) {
			return "", false
		}
	}
	if len(found) != 1 {
		return "", false
	}
	for addr := range found {
		return addr, true
	}
	return "", false
}

// addInstances adds every planned instance of the resource named base.
func (p *Plan) addInstances(into map[string]bool, base, want string) {
	for addr, ch := range p.instances {
		if ch.Action != model.ActionDelete && ch.ResourceType == want && baseOf(addr) == base {
			into[addr] = true
		}
	}
}

// livingOnly keeps the addresses that are planned and not being deleted.
func (p *Plan) livingOnly(addrs map[string]bool) map[string]bool {
	out := map[string]bool{}
	for addr := range addrs {
		if ch, ok := p.instances[addr]; ok && ch.Action != model.ActionDelete {
			out[addr] = true
		}
	}
	return out
}

// baseOf removes the index of the last part of an address.
func baseOf(addr string) string {
	module, base := split(addr)
	if module == "" {
		return base
	}
	return module + "." + base
}

// split cuts an instance address into its module path (with indexes) and its
// "type.name" without an index.
func split(addr string) (module, base string) {
	tokens := tokenize(addr)
	if len(tokens) < 2 {
		return "", addr
	}
	name := tokens[len(tokens)-1]
	if i := strings.Index(name, "["); i >= 0 {
		name = name[:i]
	}
	return strings.Join(tokens[:len(tokens)-2], "."), tokens[len(tokens)-2] + "." + name
}

// configPath turns a module path with indexes into the key of the module's
// configuration: "module.a[0].module.b" becomes "module.a.module.b.".
func configPath(module string) string {
	if module == "" {
		return ""
	}
	var parts []string
	for _, t := range tokenize(module) {
		if i := strings.Index(t, "["); i >= 0 {
			t = t[:i]
		}
		parts = append(parts, t)
	}
	return strings.Join(parts, ".") + "."
}

// tokenize splits on dots that are not inside an index.
func tokenize(s string) []string {
	var out []string
	depth, quoted, start := 0, false, 0
	for i, r := range s {
		switch {
		case r == '"':
			quoted = !quoted
		case quoted:
		case r == '[':
			depth++
		case r == ']':
			depth--
		case r == '.' && depth == 0:
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

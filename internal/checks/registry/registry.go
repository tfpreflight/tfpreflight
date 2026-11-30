// Package registry is where a new check adds itself to a run. A check lives in
// its own package, calls Register from init, and the run calls every
// registered check without any shared file being edited.
//
// Three rules are enforced here, so a check cannot break them by mistake:
//   - A check in shadow mode never shows as a warning. Its findings are
//     reduced to information until a person switches it to live.
//   - A registered check never blocks. Its findings are warnings at most.
//     Blocking needs reviewed evidence and its own change.
//   - A check that fails or panics leaves a diagnostic line and nothing else.
//     "Could not check" is never a finding and never a failure.
package registry

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// Mode says whether a check's findings are shown.
type Mode string

// The two modes of a check.
const (
	// Live findings keep their severity, up to a warning.
	Live Mode = "live"
	// Shadow findings are kept as information only. The nightly matrix reads
	// them, a user's default output does not show them as warnings.
	Shadow Mode = "shadow"
)

// ShadowNote is the first note on every finding from a shadow check.
const ShadowNote = "Shadow mode: this check is still being proven and is not reported as a warning yet."

// AWSAccess is what a check needs to call AWS: the run's resolved settings.
// It is nil in Input when AWS cannot be called in this run.
type AWSAccess struct {
	Config  sdk.Config
	Region  string
	Account string
}

// Input is what every check gets.
type Input struct {
	// Changes are the planned resource changes.
	Changes []model.PlannedChange
	// PlanJSON is the plan as Terraform printed it. It can be nil.
	PlanJSON []byte
	// RulesVersion is the AWS provider version whose rules apply.
	RulesVersion string
	// AWS is nil when the account or region could not be resolved, or the
	// inspection role could not be used.
	AWS *AWSAccess
}

// Check is one registered check.
type Check struct {
	// ID is the check's name, for example "kms-key-state". It is unique, and
	// every finding the check returns has an ID that starts with it.
	ID string
	// Class is the number of the failure class in the launch matrix.
	Class int
	// Mode is Live or Shadow. Empty means Shadow, so a new check is quiet by
	// default.
	Mode Mode
	// NeedsAWS says the check calls AWS. It is skipped when Input.AWS is nil.
	NeedsAWS bool
	// Run returns the findings. An error means "could not check".
	Run func(ctx context.Context, in Input) ([]model.Finding, error)
}

var (
	mutex  sync.Mutex
	checks = map[string]Check{}
)

// Register adds a check. It is meant for init functions and panics on a
// mistake, so the mistake shows the first time anyone runs the program.
func Register(c Check) {
	switch {
	case c.ID == "":
		panic("registry: a check has no ID")
	case c.Run == nil:
		panic("registry: check " + c.ID + " has no Run function")
	case c.Class < 1:
		panic("registry: check " + c.ID + " has no class number")
	case c.Mode != "" && c.Mode != Live && c.Mode != Shadow:
		panic("registry: check " + c.ID + " has an unknown mode " + string(c.Mode))
	}
	mutex.Lock()
	defer mutex.Unlock()
	if _, taken := checks[c.ID]; taken {
		panic("registry: check " + c.ID + " is registered twice")
	}
	checks[c.ID] = c
}

// Checks returns the registered checks, in ID order.
func Checks() []Check {
	mutex.Lock()
	defer mutex.Unlock()
	out := make([]Check, 0, len(checks))
	for _, c := range checks {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Outcome is what a run of the registered checks produced.
type Outcome struct {
	Findings []model.Finding
	// Debug has one line for each check that could not finish or was skipped.
	// It is shown only with --debug.
	Debug []string
}

// Run calls every registered check in ID order and returns what they found.
func Run(ctx context.Context, in Input) Outcome {
	var out Outcome
	for _, c := range Checks() {
		if c.NeedsAWS && in.AWS == nil {
			out.Debug = append(out.Debug, "check "+c.ID+": skipped, AWS could not be called")
			continue
		}
		found, err := call(ctx, c, in)
		if err != nil {
			out.Debug = append(out.Debug, "check "+c.ID+": could not finish: "+err.Error())
			continue
		}
		out.Findings = append(out.Findings, shape(c, found)...)
	}
	return out
}

// call runs one check and turns a panic into an error.
func call(ctx context.Context, c Check, in Input) (found []model.Finding, err error) {
	defer func() {
		if r := recover(); r != nil {
			found, err = nil, fmt.Errorf("panic: %v", r)
		}
	}()
	found, err = c.Run(ctx, in)
	for _, f := range found {
		if err == nil && !strings.HasPrefix(f.ID, c.ID) {
			err = fmt.Errorf("finding ID %q does not start with the check ID", f.ID)
		}
	}
	if err != nil {
		return nil, err
	}
	return found, nil
}

// shape applies the rules above to a check's findings.
func shape(c Check, found []model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(found))
	for _, f := range found {
		if f.Provider == "" {
			f.Provider = string(model.ProviderAWS)
		}
		if f.Severity == model.SeverityError {
			f.Severity = model.SeverityWarning
		}
		if c.Mode != Live {
			f.Severity = model.SeverityInfo
			f.Notes = append([]string{ShadowNote}, f.Notes...)
		}
		out = append(out, f)
	}
	return out
}

// Unregister removes a check. Only tests need it.
func Unregister(id string) {
	mutex.Lock()
	defer mutex.Unlock()
	delete(checks, id)
}

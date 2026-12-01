// Package kmsstate is the check "kms-key-state". It warns when a plan names a
// customer KMS key that AWS reports as unusable, so the apply would be refused.
//
// What counts as proof. The check calls kms:DescribeKey, which only reads. AWS
// answers with a KeyState. These states mean the key cannot be used to protect
// new data, so they are flagged:
//
//   - Disabled: an administrator switched the key off.
//   - PendingDeletion and PendingReplicaDeletion: the key is scheduled to go.
//   - PendingImport: the key has no key material yet.
//   - Unavailable: the key's custom key store is being deleted.
//
// Enabled is fine. Creating and Updating are short-lived, so they are never
// flagged. A few resources still accept some of these states (creating an
// alias on a disabled key works), so each resource lists the states that
// refuse it, and nothing else is flagged for that resource.
//
// What is never flagged: a key made in the same plan (it does not exist yet),
// a value that is unknown until apply, an AWS managed alias such as
// alias/aws/ebs, a key in another account or region than the run, a key that
// AWS says does not exist (that is the missing-reference check's job), and a
// value that did not change in the plan. If AWS cannot be asked, or answers
// with an error or a throttle, the check could not finish and says no
// finding.
package kmsstate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/internal/checks/state/planattr"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the check's ID. Every finding ID starts with it.
const CheckID = "kms-key-state"

// FindingID is the ID of the one finding this check returns.
const FindingID = CheckID + ".key-unusable"

// ErrKeyNotFound is what a KeyLookup returns when AWS says the key does not
// exist. The check says nothing about such a key.
var ErrKeyNotFound = errors.New("kms key not found")

// KeyLookup asks AWS for the state of one key. Any other error means AWS could
// not be asked.
type KeyLookup interface {
	// KeyState returns the KeyState of the key, given as a key ID, key ARN,
	// alias name or alias ARN.
	KeyState(ctx context.Context, keyRef string) (string, error)
}

// ErrNoClient is returned when the program has no KMS client linked in yet.
var ErrNoClient = errors.New("no KMS client is linked into this build")

// NewLookup builds the lookup for a run. The adapter that calls kms:DescribeKey
// replaces it; until then the check reports "could not check".
var NewLookup = func(access *registry.AWSAccess) (KeyLookup, error) { return nil, ErrNoClient }

// target is one place in a resource where a key is named.
type target struct {
	resource string
	path     string
	// refuses lists the key states this resource's apply refuses.
	refuses []string
}

var anyBadState = []string{"Disabled", "PendingDeletion", "PendingReplicaDeletion", "PendingImport", "Unavailable"}

// targets are the resources whose create or update call is refused for an
// unusable key.
var targets = []target{
	{"aws_ebs_volume", "kms_key_id", anyBadState},
	{"aws_db_instance", "kms_key_id", anyBadState},
	{"aws_rds_cluster", "kms_key_id", anyBadState},
	{"aws_cloudwatch_log_group", "kms_key_id", anyBadState},
	{"aws_secretsmanager_secret", "kms_key_id", anyBadState},
	{"aws_efs_file_system", "kms_key_id", anyBadState},
	{"aws_kinesis_stream", "kms_key_id", anyBadState},
	{"aws_ssm_parameter", "key_id", anyBadState},
	{"aws_instance", "root_block_device.kms_key_id", anyBadState},
	{"aws_instance", "ebs_block_device.kms_key_id", anyBadState},
	// An alias may point at a disabled key, so only a key that is going away
	// refuses it.
	{"aws_kms_alias", "target_key_id", []string{"PendingDeletion", "PendingReplicaDeletion"}},
}

var (
	keyID   = regexp.MustCompile(`^(mrk-)?[0-9a-f]{32}$|^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	aliasRE = regexp.MustCompile(`^alias/[a-zA-Z0-9/_-]+$`)
)

func init() {
	registry.Register(registry.Check{
		ID:       CheckID,
		Class:    7,
		Mode:     registry.Shadow,
		NeedsAWS: true,
		Run:      run,
	})
}

func run(ctx context.Context, in registry.Input) ([]model.Finding, error) {
	refs := collect(in)
	if len(refs) == 0 {
		return nil, nil
	}
	lookup, err := NewLookup(in.AWS)
	if err != nil {
		return nil, err
	}
	return evaluate(ctx, lookup, refs)
}

// reference is one literal key named by one resource.
type reference struct {
	address string
	path    string
	ref     string
	refuses []string
}

// collect finds every literal key in the plan that this run can ask about.
func collect(in registry.Input) []reference {
	var refs []reference
	for _, change := range in.Changes {
		if change.ProviderConfigKey != "" && change.ProviderConfigKey != model.DefaultAWSProviderKey {
			continue
		}
		for _, t := range targets {
			if change.ResourceType != t.resource {
				continue
			}
			for _, lit := range planattr.Strings(change, t.path) {
				if lit.Changed && askable(lit.Value, in.AWS) {
					refs = append(refs, reference{change.Address, lit.Path, lit.Value, t.refuses})
				}
			}
		}
	}
	return refs
}

// askable says whether value is a customer key reference in this run's account
// and region.
func askable(value string, access *registry.AWSAccess) bool {
	if strings.HasPrefix(value, "arn:") {
		parts := strings.SplitN(value, ":", 6)
		if len(parts) != 6 || parts[2] != "kms" {
			return false
		}
		if access != nil && (parts[3] != access.Region || parts[4] != access.Account) {
			return false
		}
		return askable(strings.TrimPrefix(parts[5], "key/"), nil)
	}
	if strings.HasPrefix(value, "alias/aws/") {
		return false
	}
	return keyID.MatchString(value) || aliasRE.MatchString(value)
}

// evaluate asks about each distinct key once. A lookup that fails does not
// hide a finding already proven. If nothing was proven and a lookup failed, the
// check returns the error, so the run says "could not check".
func evaluate(ctx context.Context, lookup KeyLookup, refs []reference) ([]model.Finding, error) {
	states := map[string]string{}
	var failure error
	var findings []model.Finding
	for _, r := range refs {
		state, seen := states[r.ref]
		if !seen {
			var err error
			state, err = lookup.KeyState(ctx, r.ref)
			switch {
			case errors.Is(err, ErrKeyNotFound):
				state = ""
			case err != nil:
				failure = err
				continue
			}
			states[r.ref] = state
		}
		for _, bad := range r.refuses {
			if state == bad {
				findings = append(findings, finding(r, state))
				break
			}
		}
	}
	if len(findings) == 0 && failure != nil {
		return nil, fmt.Errorf("kms:DescribeKey: %w", failure)
	}
	return findings, nil
}

func finding(r reference, state string) model.Finding {
	what := map[string]string{
		"Disabled":               "is disabled",
		"PendingDeletion":        "is scheduled for deletion",
		"PendingReplicaDeletion": "is a replica key scheduled for deletion",
		"PendingImport":          "is waiting for key material to be imported",
		"Unavailable":            "is unavailable because its custom key store is being deleted",
	}[state]
	short := r.ref
	if i := strings.LastIndex(short, ":"); i >= 0 {
		short = short[i+1:]
	}
	return model.Finding{
		ID:         FindingID,
		Resource:   r.address,
		Category:   "dependency-state",
		Severity:   model.SeverityWarning,
		Confidence: model.ConfidenceHigh,
		Title:      "KMS key cannot be used",
		Problem:    fmt.Sprintf("%s in %s names a KMS key that %s (key state %s).", r.path, r.address, what, state),
		Operation:  "kms:DescribeKey",
		Explanation: "AWS refuses to use a KMS key in this state, so the apply would fail when " +
			"it tries to protect the resource with the key.",
		Remediation: "Enable the key, cancel its deletion, or use another key.",
		Brief:       fmt.Sprintf("%s names KMS key %s, which %s.", r.address, short, what),
		Next:        "Fix: enable the key, cancel its deletion, or point the resource at another key.",
		Notes:       []string{"Found by a read-only kms:DescribeKey call. Nothing was changed."},
	}
}

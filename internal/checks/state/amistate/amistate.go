// Package amistate is the check "ami-state". It looks at the machine image a
// plan names in places other than aws_instance.ami (launch configurations,
// launch templates, spot requests and fleets) and warns when AWS says the
// apply or the first launch would fail.
//
// Two things count as proof, both from read-only EC2 calls:
//
//   - The image is not found. ec2:DescribeImages answers InvalidAMIID.NotFound
//     or InvalidAMIID.Unavailable, or lists nothing, for an image ID in this
//     region. AWS answers the same way for an image that exists but is not
//     shared with the account, and for an image in another region, so the
//     finding says "not found or not shared" and does not guess which.
//   - The architecture does not match. The image's Architecture is not one of
//     the instance type's SupportedArchitectures from ec2:DescribeInstanceTypes.
//     Launching such a pair is always refused.
//
// aws_instance gets only the architecture test, because the dependency check
// already covers a missing image there. A launch template gets only the
// not-found test, because a group can override its instance type.
//
// Nothing is flagged for an image ID that is not a literal in the plan, for a
// resource that uses another provider configuration (it may be another region
// or account), or for a value that did not change. A lookup that fails, with
// an error or a throttle, is "could not check" and never a finding.
package amistate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/internal/checks/state/planattr"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the check's ID. Every finding ID starts with it.
const CheckID = "ami-state"

// Finding IDs.
const (
	// NotFoundID is for an image AWS cannot find or that is not shared.
	NotFoundID = CheckID + ".image-not-found"
	// ArchitectureID is for an image and instance type that cannot be paired.
	ArchitectureID = CheckID + ".architecture-mismatch"
)

// ErrNoClient is returned when the program has no EC2 client linked in.
var ErrNoClient = errors.New("no EC2 client is available")

// Lookup is what the check asks AWS. Both calls only read.
type Lookup interface {
	// Image returns the image's architecture. found is false when AWS says the
	// image does not exist or is not shared with the account.
	Image(ctx context.Context, id string) (architecture string, found bool, err error)
	// Architectures returns the architectures the instance type supports. It
	// returns none when AWS does not know the type.
	Architectures(ctx context.Context, instanceType string) ([]string, error)
}

// NewLookup builds the lookup for a run. Tests replace it.
var NewLookup = func(access *registry.AWSAccess) (Lookup, error) {
	if access == nil {
		return nil, ErrNoClient
	}
	return newEC2Lookup(access), nil
}

// target is one place a plan names an image.
type target struct {
	resource string
	image    string
	// instanceType is the field next to the image, in the same object. It is
	// empty when no architecture test applies.
	instanceType string
	// archOnly skips the not-found test, for a resource another check covers.
	archOnly bool
}

var targets = []target{
	{"aws_launch_configuration", "image_id", "instance_type", false},
	// A group can override a template's instance type, so the template gets no
	// architecture test.
	{"aws_launch_template", "image_id", "", false},
	{"aws_spot_instance_request", "ami", "instance_type", false},
	{"aws_spot_fleet_request", "launch_specification.ami", "launch_specification.instance_type", false},
	{"aws_instance", "ami", "instance_type", true},
}

var imageID = regexp.MustCompile(`^ami-[0-9a-f]{8}([0-9a-f]{9})?$`)

func init() {
	registry.Register(registry.Check{
		ID:       CheckID,
		Class:    6,
		Mode:     registry.Shadow,
		NeedsAWS: true,
		Run:      run,
	})
}

// reference is one literal image in the plan, with its instance type if the
// plan states one.
type reference struct {
	address      string
	path         string
	image        string
	instanceType string
	archOnly     bool
}

func run(ctx context.Context, in registry.Input) ([]model.Finding, error) {
	refs := collect(in.Changes)
	if len(refs) == 0 {
		return nil, nil
	}
	lookup, err := NewLookup(in.AWS)
	if err != nil {
		return nil, err
	}
	return evaluate(ctx, lookup, refs)
}

func collect(changes []model.PlannedChange) []reference {
	var refs []reference
	for _, change := range changes {
		if change.ProviderConfigKey != "" && change.ProviderConfigKey != model.DefaultAWSProviderKey {
			continue
		}
		for _, t := range targets {
			if change.ResourceType == t.resource {
				refs = append(refs, references(change, t)...)
			}
		}
	}
	return refs
}

// references returns the literal, changed image IDs of one target in one change.
func references(change model.PlannedChange, t target) []reference {
	types := map[string]string{}
	if t.instanceType != "" {
		for _, lit := range planattr.Strings(change, t.instanceType) {
			types[parent(lit.Path)] = lit.Value
		}
	}
	var refs []reference
	for _, lit := range planattr.Strings(change, t.image) {
		if lit.Changed && imageID.MatchString(lit.Value) {
			refs = append(refs, reference{change.Address, lit.Path, lit.Value, types[parent(lit.Path)], t.archOnly})
		}
	}
	return refs
}

// parent drops the last step of a path, so an image and its instance type in
// the same object share one key.
func parent(path string) string {
	if i := strings.LastIndex(path, "."); i >= 0 {
		return path[:i]
	}
	return ""
}

// asker asks AWS about each image and type once and remembers the answer.
type asker struct {
	lookup Lookup
	images map[string]imageAnswer
	types  map[string][]string
}

type imageAnswer struct {
	arch  string
	found bool
}

func (a *asker) image(ctx context.Context, id string) (imageAnswer, error) {
	if img, ok := a.images[id]; ok {
		return img, nil
	}
	arch, found, err := a.lookup.Image(ctx, id)
	if err != nil {
		return imageAnswer{}, err
	}
	a.images[id] = imageAnswer{arch, found}
	return a.images[id], nil
}

func (a *asker) architectures(ctx context.Context, instanceType string) ([]string, error) {
	if supported, ok := a.types[instanceType]; ok {
		return supported, nil
	}
	supported, err := a.lookup.Architectures(ctx, instanceType)
	if err != nil {
		return nil, err
	}
	a.types[instanceType] = supported
	return supported, nil
}

// evaluate judges each reference. A failed lookup never hides a finding already
// proven. If a lookup failed and nothing was proven, the error is returned, so
// the run says "could not check".
func evaluate(ctx context.Context, lookup Lookup, refs []reference) ([]model.Finding, error) {
	a := &asker{lookup, map[string]imageAnswer{}, map[string][]string{}}
	var failure error
	var findings []model.Finding
	for _, r := range refs {
		f, err := judge(ctx, a, r)
		if err != nil {
			failure = err
			continue
		}
		if f != nil {
			findings = append(findings, *f)
		}
	}
	if len(findings) == 0 && failure != nil {
		return nil, fmt.Errorf("ec2 lookup: %w", failure)
	}
	return findings, nil
}

// judge returns the finding for one reference, or nil.
func judge(ctx context.Context, a *asker, r reference) (*model.Finding, error) {
	img, err := a.image(ctx, r.image)
	if err != nil {
		return nil, err
	}
	if !img.found {
		if r.archOnly {
			return nil, nil
		}
		f := notFound(r)
		return &f, nil
	}
	if r.instanceType == "" || img.arch == "" {
		return nil, nil
	}
	supported, err := a.architectures(ctx, r.instanceType)
	if err != nil {
		return nil, err
	}
	if len(supported) > 0 && !slices.Contains(supported, img.arch) {
		f := mismatch(r, img.arch, supported)
		return &f, nil
	}
	return nil, nil
}

func notFound(r reference) model.Finding {
	return model.Finding{
		ID:         NotFoundID,
		Resource:   r.address,
		Category:   "dependency-state",
		Severity:   model.SeverityWarning,
		Confidence: model.ConfidenceHigh,
		Title:      "Machine image not found",
		Operation:  "ec2:DescribeImages",
		Problem:    fmt.Sprintf("%s in %s names image %s, which AWS does not return in this region.", r.path, r.address, r.image),
		Explanation: "AWS gives the same answer when an image does not exist, is not shared with this " +
			"account, or lives in another region. In each case the launch is refused.",
		Remediation: "Use an image ID that exists in this region and is shared with this account.",
		Brief:       fmt.Sprintf("%s names image %s, which was not found or is not shared with this account.", r.address, r.image),
		Next:        "Check: the image ID, its region, and that it is shared with this account.",
		Notes:       []string{"Found by a read-only ec2:DescribeImages call. Nothing was changed."},
	}
}

func mismatch(r reference, arch string, supported []string) model.Finding {
	return model.Finding{
		ID:         ArchitectureID,
		Resource:   r.address,
		Category:   "dependency-state",
		Severity:   model.SeverityWarning,
		Confidence: model.ConfidenceHigh,
		Title:      "Image and instance type do not match",
		Operation:  "ec2:DescribeInstanceTypes",
		Problem: fmt.Sprintf("Image %s is %s, but instance type %s supports %s.",
			r.image, arch, r.instanceType, strings.Join(supported, ", ")),
		Explanation: "AWS refuses to launch an image on an instance type with a different processor architecture.",
		Remediation: "Use an image built for the instance type's architecture, or an instance type that matches the image.",
		Brief:       fmt.Sprintf("%s pairs a %s image with instance type %s.", r.address, arch, r.instanceType),
		Next:        "Fix: use an image and an instance type of the same architecture.",
		Notes:       []string{"Found by read-only ec2:DescribeImages and ec2:DescribeInstanceTypes calls. Nothing was changed."},
	}
}

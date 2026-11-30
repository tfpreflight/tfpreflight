// Package offeringstate is the check "instance-type-offering". It warns when a
// plan puts an instance type in an availability zone that does not offer it.
//
// The proof is ec2:DescribeInstanceTypeOfferings, a read-only call. With
// the location type "availability-zone" and filters for the zone and the type,
// AWS lists the offering. An empty list means the zone does not offer the
// type, and the launch is refused ("Unsupported" in that zone). This is not
// about spare capacity: a zone can offer a type and still be out of it at the
// moment, and nothing here can know that.
//
// Only a literal zone and a literal type in the same resource count. A zone
// that comes from a subnet, an unknown value, a zone of another region, a
// resource with another provider configuration and a value that did not change
// are skipped. A lookup that fails is "could not check", never a finding.
package offeringstate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/internal/checks/state/planattr"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

// CheckID is the check's ID. Every finding ID starts with it.
const CheckID = "instance-type-offering"

// FindingID is the ID of the one finding this check returns.
const FindingID = CheckID + ".not-offered"

// ErrNoClient is returned when the run has no AWS settings.
var ErrNoClient = errors.New("no EC2 client is available")

// Lookup asks AWS whether a zone offers an instance type.
type Lookup interface {
	// Offered reports whether the zone offers the instance type.
	Offered(ctx context.Context, zone, instanceType string) (bool, error)
}

// NewLookup builds the lookup for a run. Tests replace it.
var NewLookup = func(access *registry.AWSAccess) (Lookup, error) {
	if access == nil {
		return nil, ErrNoClient
	}
	return ec2Lookup{ec2.NewFromConfig(access.Config)}, nil
}

// resources are the types that take a zone and an instance type.
var resources = []string{"aws_instance", "aws_spot_instance_request"}

var (
	typeName = regexp.MustCompile(`^[a-z0-9]+[a-z0-9-]*\.[a-z0-9]+$`)
	zoneName = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9][a-z]$`)
)

func init() {
	registry.Register(registry.Check{
		ID:       CheckID,
		Class:    5,
		Mode:     registry.Shadow,
		NeedsAWS: true,
		Run:      run,
	})
}

type pair struct {
	address, zone, instanceType string
}

func run(ctx context.Context, in registry.Input) ([]model.Finding, error) {
	pairs := collect(in)
	if len(pairs) == 0 {
		return nil, nil
	}
	lookup, err := NewLookup(in.AWS)
	if err != nil {
		return nil, err
	}
	var findings []model.Finding
	var failure error
	asked := map[pair]bool{}
	for _, p := range pairs {
		key := pair{zone: p.zone, instanceType: p.instanceType}
		offered, seen := asked[key]
		if !seen {
			var err error
			offered, err = lookup.Offered(ctx, p.zone, p.instanceType)
			if err != nil {
				failure = err
				continue
			}
			asked[key] = offered
		}
		if !offered {
			findings = append(findings, finding(p))
		}
	}
	if len(findings) == 0 && failure != nil {
		return nil, fmt.Errorf("ec2:DescribeInstanceTypeOfferings: %w", failure)
	}
	return findings, nil
}

func collect(in registry.Input) []pair {
	var out []pair
	for _, change := range in.Changes {
		if change.ProviderConfigKey != "" && change.ProviderConfigKey != model.DefaultAWSProviderKey {
			continue
		}
		if !contains(resources, change.ResourceType) {
			continue
		}
		zones := planattr.Strings(change, "availability_zone")
		types := planattr.Strings(change, "instance_type")
		if len(zones) != 1 || len(types) != 1 || (!zones[0].Changed && !types[0].Changed) {
			continue
		}
		zone, typ := zones[0].Value, types[0].Value
		if !zoneName.MatchString(zone) || !typeName.MatchString(typ) {
			continue
		}
		// A zone name starts with its region.
		if in.AWS != nil && !strings.HasPrefix(zone, in.AWS.Region) {
			continue
		}
		out = append(out, pair{change.Address, zone, typ})
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func finding(p pair) model.Finding {
	return model.Finding{
		ID:         FindingID,
		Resource:   p.address,
		Category:   "dependency-state",
		Severity:   model.SeverityWarning,
		Confidence: model.ConfidenceHigh,
		Title:      "Instance type not offered in the zone",
		Operation:  "ec2:DescribeInstanceTypeOfferings",
		Problem:    fmt.Sprintf("%s asks for instance type %s in zone %s, and AWS says that zone does not offer it.", p.address, p.instanceType, p.zone),
		Explanation: "Not every zone offers every instance type. A launch in a zone that does not offer " +
			"the type is refused. This is about what the zone offers, not about free capacity.",
		Remediation: "Use a zone that offers the type, or another instance type.",
		Brief:       fmt.Sprintf("%s: zone %s does not offer instance type %s.", p.address, p.zone, p.instanceType),
		Next:        "Fix: pick another zone or another instance type.",
		Notes:       []string{"Found by a read-only ec2:DescribeInstanceTypeOfferings call. Nothing was changed."},
	}
}

// ec2API is the part of the EC2 client the lookup uses.
type ec2API interface {
	DescribeInstanceTypeOfferings(context.Context, *ec2.DescribeInstanceTypeOfferingsInput, ...func(*ec2.Options)) (*ec2.DescribeInstanceTypeOfferingsOutput, error)
}

type ec2Lookup struct{ api ec2API }

// Offered implements Lookup. Any API error is returned as an error, so an
// unknown type name or a denied call is never read as "not offered".
func (l ec2Lookup) Offered(ctx context.Context, zone, instanceType string) (bool, error) {
	out, err := l.api.DescribeInstanceTypeOfferings(ctx, &ec2.DescribeInstanceTypeOfferingsInput{
		LocationType: ec2types.LocationTypeAvailabilityZone,
		Filters: []ec2types.Filter{
			{Name: strPtr("location"), Values: []string{zone}},
			{Name: strPtr("instance-type"), Values: []string{instanceType}},
		},
	})
	if err != nil {
		return false, err
	}
	return len(out.InstanceTypeOfferings) > 0, nil
}

func strPtr(s string) *string { return &s }

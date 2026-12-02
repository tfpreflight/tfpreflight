package offeringstate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

type fake struct {
	offered map[string]bool
	err     error
	calls   int
}

func (f *fake) Offered(_ context.Context, zone, typ string) (bool, error) {
	f.calls++
	return f.offered[zone+"/"+typ], f.err
}

func instance(zone, typ string) model.PlannedChange {
	return model.PlannedChange{
		Address: "aws_instance.i", ResourceType: "aws_instance", Action: model.ActionCreate,
		After: map[string]any{"availability_zone": zone, "instance_type": typ},
	}
}

func runWith(t *testing.T, l Lookup, changes ...model.PlannedChange) ([]model.Finding, error) {
	t.Helper()
	old := NewLookup
	NewLookup = func(*registry.AWSAccess) (Lookup, error) { return l, nil }
	t.Cleanup(func() { NewLookup = old })
	return run(context.Background(), registry.Input{Changes: changes, AWS: &registry.AWSAccess{Region: "us-east-1"}})
}

func TestFlagsOnlyWhenZoneDoesNotOfferType(t *testing.T) {
	f := &fake{offered: map[string]bool{"us-east-1a/t3.micro": true}}
	got, err := runWith(t, f, instance("us-east-1a", "t3.micro"), instance("us-east-1b", "t3.micro"))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
	if got[0].ID != FindingID || !strings.HasPrefix(got[0].Next, "Fix: ") || !strings.HasSuffix(got[0].Brief, ".") {
		t.Fatalf("%+v", got[0])
	}
}

func TestSkips(t *testing.T) {
	unknown := instance("", "t3.micro")
	unknown.After = map[string]any{"availability_zone": nil, "instance_type": "t3.micro"}
	unknown.AfterUnknown = map[string]any{"availability_zone": true}
	unchanged := instance("us-east-1b", "t3.micro")
	unchanged.Action = model.ActionUpdate
	unchanged.Before = unchanged.After
	west := instance("us-east-1b", "t3.micro")
	west.ProviderConfigKey = "aws.west"
	for name, c := range map[string]model.PlannedChange{
		"unknown zone": unknown, "unchanged": unchanged, "other provider": west,
		"other region": instance("eu-west-1a", "t3.micro"), "bad type": instance("us-east-1a", "weird"),
	} {
		f := &fake{}
		if got, err := runWith(t, f, c); err != nil || len(got) != 0 || f.calls != 0 {
			t.Errorf("%s: %+v, %v, calls %d", name, got, err, f.calls)
		}
	}
}

func TestErrorMeansCouldNotCheck(t *testing.T) {
	got, err := runWith(t, &fake{err: errors.New("throttled")}, instance("us-east-1a", "t3.micro"))
	if err == nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

type fakeEC2 struct {
	out ec2.DescribeInstanceTypeOfferingsOutput
	err error
}

func (f fakeEC2) DescribeInstanceTypeOfferings(context.Context, *ec2.DescribeInstanceTypeOfferingsInput, ...func(*ec2.Options)) (*ec2.DescribeInstanceTypeOfferingsOutput, error) {
	return &f.out, f.err
}

func TestAdapter(t *testing.T) {
	none := ec2Lookup{fakeEC2{}}
	if ok, err := none.Offered(context.Background(), "us-east-1a", "t3.micro"); ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	some := ec2Lookup{fakeEC2{out: ec2.DescribeInstanceTypeOfferingsOutput{InstanceTypeOfferings: []ec2types.InstanceTypeOffering{{}}}}}
	if ok, err := some.Offered(context.Background(), "us-east-1a", "t3.micro"); !ok || err != nil {
		t.Fatalf("%v %v", ok, err)
	}
	bad := ec2Lookup{fakeEC2{err: errors.New("InvalidParameterValue")}}
	if _, err := bad.Offered(context.Background(), "us-east-1a", "zz.zz"); err == nil {
		t.Fatal("an API error must not read as not offered")
	}
}

func TestWithoutAWS(t *testing.T) {
	_, err := run(context.Background(), registry.Input{Changes: []model.PlannedChange{instance("us-east-1a", "t3.micro")}})
	if !errors.Is(err, ErrNoClient) {
		t.Fatalf("%v", err)
	}
}

func TestRegistered(t *testing.T) {
	for _, c := range registry.Checks() {
		if c.ID == CheckID && c.Class == 5 && c.NeedsAWS && c.Mode != registry.Live {
			return
		}
	}
	t.Fatal("not registered")
}

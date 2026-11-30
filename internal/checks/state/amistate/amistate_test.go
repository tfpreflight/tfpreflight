package amistate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

const (
	armImage = "ami-0123456789abcdef0"
	x86Image = "ami-0fedcba987654321f"
	gone     = "ami-00000000000000000"
)

type fake struct {
	images map[string]string
	types  map[string][]string
	err    error
}

func (f fake) Image(_ context.Context, id string) (string, bool, error) {
	a, ok := f.images[id]
	return a, ok, f.err
}

func (f fake) Architectures(_ context.Context, t string) ([]string, error) {
	return f.types[t], f.err
}

var world = fake{
	images: map[string]string{armImage: "arm64", x86Image: "x86_64"},
	types:  map[string][]string{"m5.large": {"x86_64"}, "t4g.small": {"arm64"}},
}

func runWith(t *testing.T, l Lookup, changes ...model.PlannedChange) ([]model.Finding, error) {
	t.Helper()
	old := NewLookup
	NewLookup = func(*registry.AWSAccess) (Lookup, error) { return l, nil }
	t.Cleanup(func() { NewLookup = old })
	return run(context.Background(), registry.Input{Changes: changes, AWS: &registry.AWSAccess{Region: "us-east-1"}})
}

func lc(image, typ string) model.PlannedChange {
	return model.PlannedChange{
		Address: "aws_launch_configuration.t", ResourceType: "aws_launch_configuration", Action: model.ActionCreate,
		After: map[string]any{"image_id": image, "instance_type": typ},
	}
}

func TestMissingImageIsFlaggedOnEveryTarget(t *testing.T) {
	spot := model.PlannedChange{
		Address: "aws_spot_instance_request.s", ResourceType: "aws_spot_instance_request", Action: model.ActionCreate,
		After: map[string]any{"ami": gone, "instance_type": "m5.large"},
	}
	fleet := model.PlannedChange{
		Address: "aws_spot_fleet_request.f", ResourceType: "aws_spot_fleet_request", Action: model.ActionCreate,
		After: map[string]any{"launch_specification": []any{map[string]any{"ami": gone, "instance_type": "m5.large"}}},
	}
	template := model.PlannedChange{
		Address: "aws_launch_template.l", ResourceType: "aws_launch_template", Action: model.ActionCreate,
		After: map[string]any{"image_id": gone},
	}
	got, err := runWith(t, world, lc(gone, "m5.large"), spot, fleet, template)
	if err != nil || len(got) != 4 {
		t.Fatalf("got %+v, %v", got, err)
	}
	for _, f := range got {
		if f.ID != NotFoundID || !strings.HasPrefix(f.Next, "Check: ") || !strings.HasSuffix(f.Brief, ".") {
			t.Fatalf("%+v", f)
		}
	}
}

func TestArchitectureMismatch(t *testing.T) {
	got, err := runWith(t, world, lc(armImage, "m5.large"))
	if err != nil || len(got) != 1 || got[0].ID != ArchitectureID {
		t.Fatalf("got %+v, %v", got, err)
	}
	if got, err := runWith(t, world, lc(armImage, "t4g.small"), lc(x86Image, "m5.large")); err != nil || len(got) != 0 {
		t.Fatalf("matching pairs flagged: %+v, %v", got, err)
	}
}

func TestTemplateGetsNoArchitectureTest(t *testing.T) {
	template := model.PlannedChange{
		Address: "aws_launch_template.l", ResourceType: "aws_launch_template", Action: model.ActionCreate,
		After: map[string]any{"image_id": armImage, "instance_type": "m5.large"},
	}
	if got, err := runWith(t, world, template); err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestInstanceKeepsOnlyTheArchitectureTest(t *testing.T) {
	inst := func(image, typ string) model.PlannedChange {
		return model.PlannedChange{
			Address: "aws_instance.i", ResourceType: "aws_instance", Action: model.ActionCreate,
			After: map[string]any{"ami": image, "instance_type": typ},
		}
	}
	if got, err := runWith(t, world, inst(gone, "m5.large")); err != nil || len(got) != 0 {
		t.Fatalf("missing image on aws_instance belongs to the dependency check: %+v, %v", got, err)
	}
	if got, err := runWith(t, world, inst(armImage, "m5.large")); err != nil || len(got) != 1 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestSilentCases(t *testing.T) {
	unknown := lc("", "m5.large")
	unknown.After = map[string]any{"image_id": nil, "instance_type": "m5.large"}
	unknown.AfterUnknown = map[string]any{"image_id": true}
	unchanged := lc(gone, "m5.large")
	unchanged.Action = model.ActionUpdate
	unchanged.Before = map[string]any{"image_id": gone}
	other := lc(gone, "m5.large")
	other.ProviderConfigKey = "aws.west"
	for name, change := range map[string]model.PlannedChange{
		"unknown": unknown, "unchanged": unchanged, "other provider": other,
		"not an image id": lc("resolve:ssm:/x", "m5.large"), "unknown type": lc(armImage, "z9.huge"),
	} {
		if got, err := runWith(t, world, change); err != nil || len(got) != 0 {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
}

func TestLookupErrorMeansCouldNotCheck(t *testing.T) {
	got, err := runWith(t, fake{err: errors.New("RequestLimitExceeded")}, lc(gone, "m5.large"))
	if err == nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestWithoutAWSTheCheckCouldNotFinish(t *testing.T) {
	_, err := run(context.Background(), registry.Input{Changes: []model.PlannedChange{lc(gone, "m5.large")}})
	if !errors.Is(err, ErrNoClient) {
		t.Fatalf("err = %v", err)
	}
}

type fakeEC2 struct {
	images ec2.DescribeImagesOutput
	types  ec2.DescribeInstanceTypesOutput
	err    error
}

func (f fakeEC2) DescribeImages(context.Context, *ec2.DescribeImagesInput, ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error) {
	return &f.images, f.err
}

func (f fakeEC2) DescribeInstanceTypes(context.Context, *ec2.DescribeInstanceTypesInput, ...func(*ec2.Options)) (*ec2.DescribeInstanceTypesOutput, error) {
	return &f.types, f.err
}

func TestAdapterOnlyTrustsAWSNotFoundCodes(t *testing.T) {
	notFound := &smithy.GenericAPIError{Code: "InvalidAMIID.NotFound"}
	if _, found, err := (ec2Lookup{fakeEC2{err: notFound}}).Image(context.Background(), gone); found || err != nil {
		t.Fatalf("found=%v err=%v", found, err)
	}
	denied := &smithy.GenericAPIError{Code: "UnauthorizedOperation"}
	if _, _, err := (ec2Lookup{fakeEC2{err: denied}}).Image(context.Background(), gone); err == nil {
		t.Fatal("an access error must stay an error")
	}
	malformed := &smithy.GenericAPIError{Code: "InvalidAMIID.Malformed"}
	if _, _, err := (ec2Lookup{fakeEC2{err: malformed}}).Image(context.Background(), gone); err == nil {
		t.Fatal("a malformed ID is not a not-found answer")
	}
	empty := fakeEC2{}
	if _, found, err := (ec2Lookup{empty}).Image(context.Background(), gone); found || err != nil {
		t.Fatalf("empty list: found=%v err=%v", found, err)
	}
}

func TestAdapterReadsArchitectures(t *testing.T) {
	api := fakeEC2{
		images: ec2.DescribeImagesOutput{Images: []ec2types.Image{{Architecture: ec2types.ArchitectureValuesArm64}}},
		types: ec2.DescribeInstanceTypesOutput{InstanceTypes: []ec2types.InstanceTypeInfo{
			{ProcessorInfo: &ec2types.ProcessorInfo{SupportedArchitectures: []ec2types.ArchitectureType{"i386", "x86_64"}}},
		}},
	}
	arch, found, err := (ec2Lookup{api}).Image(context.Background(), armImage)
	if arch != "arm64" || !found || err != nil {
		t.Fatalf("%q %v %v", arch, found, err)
	}
	got, err := (ec2Lookup{api}).Architectures(context.Background(), "m5.large")
	if err != nil || len(got) != 2 || got[1] != "x86_64" {
		t.Fatalf("%v %v", got, err)
	}
	bad := fakeEC2{err: &smithy.GenericAPIError{Code: "InvalidInstanceType"}}
	if got, err := (ec2Lookup{bad}).Architectures(context.Background(), "z9"); got != nil || err != nil {
		t.Fatalf("%v %v", got, err)
	}
}

func TestRegistered(t *testing.T) {
	for _, c := range registry.Checks() {
		if c.ID == CheckID {
			if !c.NeedsAWS || c.Class != 6 || c.Mode == registry.Live {
				t.Fatalf("%+v", c)
			}
			return
		}
	}
	t.Fatal("not registered")
}

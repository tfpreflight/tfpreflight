package amistate

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
)

// ec2API is the part of the EC2 client the lookup uses.
type ec2API interface {
	DescribeImages(context.Context, *ec2.DescribeImagesInput, ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error)
	DescribeInstanceTypes(context.Context, *ec2.DescribeInstanceTypesInput, ...func(*ec2.Options)) (*ec2.DescribeInstanceTypesOutput, error)
}

type ec2Lookup struct{ api ec2API }

func newEC2Lookup(access *registry.AWSAccess) Lookup {
	return ec2Lookup{ec2.NewFromConfig(access.Config)}
}

// Image implements Lookup. Only AWS's own not-found codes mean "not found".
func (l ec2Lookup) Image(ctx context.Context, id string) (string, bool, error) {
	out, err := l.api.DescribeImages(ctx, &ec2.DescribeImagesInput{ImageIds: []string{id}})
	if err != nil {
		switch code(err) {
		case "InvalidAMIID.NotFound", "InvalidAMIID.Unavailable":
			return "", false, nil
		}
		return "", false, err
	}
	if len(out.Images) == 0 {
		return "", false, nil
	}
	return string(out.Images[0].Architecture), true, nil
}

// Architectures implements Lookup.
func (l ec2Lookup) Architectures(ctx context.Context, instanceType string) ([]string, error) {
	out, err := l.api.DescribeInstanceTypes(ctx, &ec2.DescribeInstanceTypesInput{
		InstanceTypes: []ec2types.InstanceType{ec2types.InstanceType(instanceType)},
	})
	if err != nil {
		if code(err) == "InvalidInstanceType" {
			return nil, nil
		}
		return nil, err
	}
	var archs []string
	for _, info := range out.InstanceTypes {
		if info.ProcessorInfo != nil {
			for _, a := range info.ProcessorInfo.SupportedArchitectures {
				archs = append(archs, string(a))
			}
		}
	}
	return archs, nil
}

func code(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorCode()
	}
	return ""
}

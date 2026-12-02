package kmsstate

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
)

// kmsAPI is the part of the KMS client the lookup uses.
type kmsAPI interface {
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
}

type kmsLookup struct{ api kmsAPI }

func newKMSLookup(access *registry.AWSAccess) (KeyLookup, error) {
	if access == nil {
		return nil, ErrNoClient
	}
	return kmsLookup{kms.NewFromConfig(access.Config)}, nil
}

// KeyState implements KeyLookup with kms:DescribeKey, which only reads. Only
// AWS's own NotFoundException means the key does not exist. Every other error,
// such as a denied call or a throttle, is returned as an error.
func (l kmsLookup) KeyState(ctx context.Context, keyRef string) (string, error) {
	out, err := l.api.DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: &keyRef})
	if err != nil {
		var missing *kmstypes.NotFoundException
		if errors.As(err, &missing) {
			return "", ErrKeyNotFound
		}
		return "", err
	}
	if out.KeyMetadata == nil {
		return "", errors.New("DescribeKey returned no key metadata")
	}
	return string(out.KeyMetadata.KeyState), nil
}

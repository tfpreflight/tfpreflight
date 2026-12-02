package kmsstate

import (
	"context"
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
)

type fakeKMS struct {
	out *kms.DescribeKeyOutput
	err error
	got string
}

func (f *fakeKMS) DescribeKey(_ context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	f.got = *in.KeyId
	return f.out, f.err
}

func TestAdapterReturnsKeyState(t *testing.T) {
	f := &fakeKMS{out: &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyState: kmstypes.KeyStateDisabled}}}
	state, err := kmsLookup{f}.KeyState(context.Background(), "alias/mine")
	if err != nil || state != "Disabled" || f.got != "alias/mine" {
		t.Fatalf("state=%q err=%v asked=%q", state, err, f.got)
	}
}

func TestAdapterMapsOnlyNotFoundException(t *testing.T) {
	_, err := kmsLookup{&fakeKMS{err: &kmstypes.NotFoundException{}}}.KeyState(context.Background(), keyA)
	if !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("err = %v", err)
	}
	for _, e := range []error{&kmstypes.DisabledException{}, &kmstypes.InvalidArnException{}, errors.New("ThrottlingException")} {
		_, err := kmsLookup{&fakeKMS{err: e}}.KeyState(context.Background(), keyA)
		if err == nil || errors.Is(err, ErrKeyNotFound) {
			t.Fatalf("%T must stay an error that is not not-found, got %v", e, err)
		}
	}
}

func TestAdapterRejectsAnEmptyAnswer(t *testing.T) {
	if _, err := (kmsLookup{&fakeKMS{out: &kms.DescribeKeyOutput{}}}).KeyState(context.Background(), keyA); err == nil {
		t.Fatal("an answer without metadata must be an error")
	}
}

func TestDefaultLookupNeedsAWSSettings(t *testing.T) {
	if _, err := NewLookup(nil); !errors.Is(err, ErrNoClient) {
		t.Fatalf("err = %v", err)
	}
	if l, err := NewLookup(&registry.AWSAccess{}); err != nil || l == nil {
		t.Fatalf("%v %v", l, err)
	}
}

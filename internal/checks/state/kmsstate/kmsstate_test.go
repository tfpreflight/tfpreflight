package kmsstate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/internal/checks/registry"
	"github.com/tfpreflight/tfpreflight/rules/model"
)

const (
	keyA = "11111111-2222-3333-4444-555555555555"
	keyB = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
)

var access = &registry.AWSAccess{Region: "us-east-1", Account: "123456789012"}

type fake struct {
	states map[string]string
	err    error
	calls  []string
}

func (f *fake) KeyState(_ context.Context, ref string) (string, error) {
	f.calls = append(f.calls, ref)
	if f.err != nil {
		return "", f.err
	}
	s, ok := f.states[ref]
	if !ok {
		return "", ErrKeyNotFound
	}
	return s, nil
}

func volume(key any, action model.Action) model.PlannedChange {
	return model.PlannedChange{
		Address: "aws_ebs_volume.v", ResourceType: "aws_ebs_volume", Action: action,
		After: map[string]any{"kms_key_id": key},
	}
}

func runWith(t *testing.T, f *fake, changes ...model.PlannedChange) ([]model.Finding, error) {
	t.Helper()
	old := NewLookup
	NewLookup = func(*registry.AWSAccess) (KeyLookup, error) { return f, nil }
	t.Cleanup(func() { NewLookup = old })
	return run(context.Background(), registry.Input{Changes: changes, AWS: access})
}

func TestFlagsEveryUnusableState(t *testing.T) {
	for _, state := range []string{"Disabled", "PendingDeletion", "PendingReplicaDeletion", "PendingImport", "Unavailable"} {
		got, err := runWith(t, &fake{states: map[string]string{keyA: state}}, volume(keyA, model.ActionCreate))
		if err != nil || len(got) != 1 {
			t.Fatalf("%s: got %+v, %v", state, got, err)
		}
		f := got[0]
		if f.ID != FindingID || f.Resource != "aws_ebs_volume.v" || !strings.HasPrefix(f.ID, CheckID) {
			t.Fatalf("%s: %+v", state, f)
		}
		if !strings.HasSuffix(f.Brief, ".") || !strings.HasPrefix(f.Next, "Fix: ") {
			t.Fatalf("%s: brief %q next %q", state, f.Brief, f.Next)
		}
	}
}

func TestSilentWhenUsableOrTransient(t *testing.T) {
	for _, state := range []string{"Enabled", "Creating", "Updating", ""} {
		got, err := runWith(t, &fake{states: map[string]string{keyA: state}}, volume(keyA, model.ActionCreate))
		if err != nil || len(got) != 0 {
			t.Fatalf("%q: got %+v, %v", state, got, err)
		}
	}
}

func TestNotFoundIsNotThisChecksFinding(t *testing.T) {
	got, err := runWith(t, &fake{}, volume(keyA, model.ActionCreate))
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestAWSErrorMeansCouldNotCheck(t *testing.T) {
	got, err := runWith(t, &fake{err: errors.New("ThrottlingException")}, volume(keyA, model.ActionCreate))
	if err == nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestProvenFindingSurvivesAnotherLookupFailing(t *testing.T) {
	f := &failOne{bad: keyB, state: "Disabled"}
	old := NewLookup
	NewLookup = func(*registry.AWSAccess) (KeyLookup, error) { return f, nil }
	defer func() { NewLookup = old }()
	other := volume(keyB, model.ActionCreate)
	other.Address = "aws_ebs_volume.w"
	got, err := run(context.Background(), registry.Input{Changes: []model.PlannedChange{volume(keyA, model.ActionCreate), other}, AWS: access})
	if err != nil || len(got) != 1 || got[0].Resource != "aws_ebs_volume.v" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

type failOne struct{ bad, state string }

func (f *failOne) KeyState(_ context.Context, ref string) (string, error) {
	if ref == f.bad {
		return "", errors.New("timeout")
	}
	return f.state, nil
}

func TestWhatIsNeverAsked(t *testing.T) {
	unknown := volume(nil, model.ActionCreate)
	unknown.AfterUnknown = map[string]any{"kms_key_id": true}
	madeHere := volume(keyA, model.ActionCreate)
	madeHere.CreatedHere = map[string]bool{"kms_key_id": true}
	unchanged := volume(keyA, model.ActionUpdate)
	unchanged.Before = map[string]any{"kms_key_id": keyA}
	otherProvider := volume(keyA, model.ActionCreate)
	otherProvider.ProviderConfigKey = "aws.west"
	cases := map[string]model.PlannedChange{
		"unknown":        unknown,
		"made here":      madeHere,
		"unchanged":      unchanged,
		"deleted":        volume(keyA, model.ActionDelete),
		"aws managed":    volume("alias/aws/ebs", model.ActionCreate),
		"not a key":      volume("my-key", model.ActionCreate),
		"other provider": otherProvider,
	}
	for name, change := range cases {
		f := &fake{states: map[string]string{keyA: "Disabled"}}
		got, err := runWith(t, f, change)
		if err != nil || len(got) != 0 || len(f.calls) != 0 {
			t.Errorf("%s: findings %+v, err %v, calls %v", name, got, err, f.calls)
		}
	}
}

func TestChangedKeyOnUpdateAndArnAndAlias(t *testing.T) {
	arn := "arn:aws:kms:us-east-1:123456789012:key/" + keyA
	update := volume(arn, model.ActionUpdate)
	update.Before = map[string]any{"kms_key_id": keyB}
	f := &fake{states: map[string]string{arn: "Disabled", "alias/mine": "PendingDeletion"}}
	alias := model.PlannedChange{
		Address: "aws_kms_alias.a", ResourceType: "aws_kms_alias", Action: model.ActionCreate,
		After: map[string]any{"target_key_id": "alias/mine"},
	}
	got, err := runWith(t, f, update, alias)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestAliasToDisabledKeyIsAllowed(t *testing.T) {
	alias := model.PlannedChange{
		Address: "aws_kms_alias.a", ResourceType: "aws_kms_alias", Action: model.ActionCreate,
		After: map[string]any{"target_key_id": keyA},
	}
	got, err := runWith(t, &fake{states: map[string]string{keyA: "Disabled"}}, alias)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestNestedBlockAndOneLookupPerKey(t *testing.T) {
	inst := model.PlannedChange{
		Address: "aws_instance.i", ResourceType: "aws_instance", Action: model.ActionCreate,
		After: map[string]any{"root_block_device": []any{map[string]any{"kms_key_id": keyA}}},
	}
	f := &fake{states: map[string]string{keyA: "Disabled"}}
	got, err := runWith(t, f, inst, volume(keyA, model.ActionCreate))
	if err != nil || len(got) != 2 || len(f.calls) != 1 {
		t.Fatalf("got %+v, %v, calls %v", got, err, f.calls)
	}
}

func TestWithoutAWSSettingsTheCheckCouldNotFinish(t *testing.T) {
	_, err := run(context.Background(), registry.Input{Changes: []model.PlannedChange{volume(keyA, model.ActionCreate)}})
	if !errors.Is(err, ErrNoClient) {
		t.Fatalf("err = %v", err)
	}
}

func TestRegistered(t *testing.T) {
	for _, c := range registry.Checks() {
		if c.ID == CheckID {
			if !c.NeedsAWS || c.Class != 7 || c.Mode == registry.Live {
				t.Fatalf("%+v", c)
			}
			return
		}
	}
	t.Fatal("not registered")
}

func TestOwnKeyInABadStateGivesExactlyOneFinding(t *testing.T) {
	ownARN := "arn:aws:kms:us-east-1:123456789012:key/" + keyA
	for _, ref := range []string{keyA, ownARN} {
		for _, state := range []string{"Disabled", "PendingDeletion", "PendingImport"} {
			f := &fake{states: map[string]string{ref: state}}
			got, err := runWith(t, f, volume(ref, model.ActionCreate))
			if err != nil || len(got) != 1 || got[0].Resource != "aws_ebs_volume.v" || got[0].ID != FindingID {
				t.Fatalf("%s %s: got %+v, %v", ref, state, got, err)
			}
			if len(f.calls) != 1 || f.calls[0] != ref {
				t.Fatalf("%s %s: calls %v", ref, state, f.calls)
			}
		}
	}
}

func TestKeyInAnotherAccountOrRegionIsCouldNotCheck(t *testing.T) {
	for name, ref := range map[string]string{
		"other region":       "arn:aws:kms:eu-west-1:123456789012:key/" + keyA,
		"other account":      "arn:aws:kms:us-east-1:999999999999:key/" + keyA,
		"alias other region": "arn:aws:kms:eu-west-1:123456789012:alias/mine",
	} {
		f := &fake{states: map[string]string{ref: "Disabled"}}
		got, err := runWith(t, f, volume(ref, model.ActionCreate))
		if len(got) != 0 {
			t.Errorf("%s: a finding was returned: %+v", name, got)
		}
		if err == nil || !strings.Contains(err.Error(), "aws_ebs_volume.v kms_key_id") ||
			!strings.Contains(err.Error(), "another account or region") {
			t.Errorf("%s: err = %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "999999999999") || strings.Contains(err.Error(), "123456789012")) {
			t.Errorf("%s: the error shows an account number: %v", name, err)
		}
		if len(f.calls) != 0 {
			t.Errorf("%s: AWS was called for a foreign key: %v", name, f.calls)
		}
	}
}

func TestProvenFindingIsKeptNextToASkippedForeignKey(t *testing.T) {
	foreign := volume("arn:aws:kms:eu-west-1:123456789012:key/"+keyB, model.ActionCreate)
	foreign.Address = "aws_ebs_volume.far"
	f := &fake{states: map[string]string{keyA: "Disabled"}}
	got, err := runWith(t, f, volume(keyA, model.ActionCreate), foreign)
	if err != nil || len(got) != 1 || got[0].Resource != "aws_ebs_volume.v" {
		t.Fatalf("got %+v, %v", got, err)
	}
	if len(f.calls) != 1 {
		t.Fatalf("calls %v", f.calls)
	}
}

func TestForeignKeyAndUsableOwnKeyIsStillCouldNotCheck(t *testing.T) {
	foreign := volume("arn:aws:kms:us-east-1:999999999999:key/"+keyB, model.ActionCreate)
	foreign.Address = "aws_ebs_volume.far"
	got, err := runWith(t, &fake{states: map[string]string{keyA: "Enabled"}}, volume(keyA, model.ActionCreate), foreign)
	if err == nil || len(got) != 0 || !strings.Contains(err.Error(), "aws_ebs_volume.far") {
		t.Fatalf("got %+v, %v", got, err)
	}
}

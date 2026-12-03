package kmsstate

import (
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

const (
	ownAliasARN     = "arn:aws:kms:us-east-1:123456789012:alias/mine"
	otherAcctAlias  = "arn:aws:kms:us-east-1:999999999999:alias/mine"
	otherRegionARN  = "arn:aws:kms:eu-west-1:123456789012:alias/mine"
	aliasTargetPath = "target_key_id"
)

func aliasResource(target string) model.PlannedChange {
	return model.PlannedChange{
		Address: "aws_kms_alias.a", ResourceType: "aws_kms_alias", Action: model.ActionCreate,
		After: map[string]any{aliasTargetPath: target},
	}
}

func TestOwnAliasARNOnADisabledKeyGivesOneFinding(t *testing.T) {
	f := &fake{states: map[string]string{ownAliasARN: "Disabled"}}
	got, err := runWith(t, f, volume(ownAliasARN, model.ActionCreate))
	if err != nil || len(got) != 1 || got[0].Resource != "aws_ebs_volume.v" || got[0].ID != FindingID {
		t.Fatalf("got %+v, %v", got, err)
	}
	if len(f.calls) != 1 || f.calls[0] != ownAliasARN {
		t.Fatalf("the lookup must get the full alias ARN once: %v", f.calls)
	}
}

func TestOwnAliasARNOnAnEnabledKeyIsSilent(t *testing.T) {
	f := &fake{states: map[string]string{ownAliasARN: "Enabled"}}
	got, err := runWith(t, f, volume(ownAliasARN, model.ActionCreate))
	if err != nil || len(got) != 0 || len(f.calls) != 1 {
		t.Fatalf("got %+v, %v, calls %v", got, err, f.calls)
	}
}

func TestAliasARNInAnotherAccountOrRegionIsCouldNotFinish(t *testing.T) {
	for name, ref := range map[string]string{"other account": otherAcctAlias, "other region": otherRegionARN} {
		f := &fake{states: map[string]string{ref: "Disabled"}}
		got, err := runWith(t, f, volume(ref, model.ActionCreate))
		if len(got) != 0 {
			t.Errorf("%s: a finding was returned: %+v", name, got)
		}
		if err == nil || !strings.Contains(err.Error(), "aws_ebs_volume.v kms_key_id") {
			t.Errorf("%s: the error must name the resource: %v", name, err)
		}
		if err != nil && (strings.Contains(err.Error(), "999999999999") || strings.Contains(err.Error(), "123456789012")) {
			t.Errorf("%s: the error shows an account number: %v", name, err)
		}
		if len(f.calls) != 0 {
			t.Errorf("%s: AWS was called: %v", name, f.calls)
		}
	}
}

func TestAliasResourceTargetingAliasARNs(t *testing.T) {
	f := &fake{states: map[string]string{ownAliasARN: "PendingDeletion"}}
	got, err := runWith(t, f, aliasResource(ownAliasARN))
	if err != nil || len(got) != 1 || got[0].Resource != "aws_kms_alias.a" {
		t.Fatalf("PendingDeletion: got %+v, %v", got, err)
	}
	// An alias on a disabled key is accepted by AWS.
	f = &fake{states: map[string]string{ownAliasARN: "Disabled"}}
	if got, err := runWith(t, f, aliasResource(ownAliasARN)); err != nil || len(got) != 0 {
		t.Fatalf("Disabled: got %+v, %v", got, err)
	}
}

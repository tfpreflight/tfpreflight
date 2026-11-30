package report

import (
	"slices"
	"strings"
	"testing"

	"github.com/tfpreflight/tfpreflight/rules/model"
)

// An error the result can only call "unexpected" must keep its original text
// somewhere, shortened for sharing. Errors that the result explains are not
// repeated.
func TestUnclassifiedAWSErrorsKeepsOnlyWhatTheResultCannotExplain(t *testing.T) {
	const internal = "operation error EC2: DescribeSubnets, https response error StatusCode: 500, RequestID: abc, api error InternalError: we hit a problem for arn:aws:iam::123456789012:role/deploy in account 123456789012"
	planOnly := model.ResourceCoverage{Resource: "aws_subnet.a", Permissions: model.CheckPartialSimulationUnavailable, Conflicts: model.CheckNotApplicable, Quota: model.CheckNotApplicable}
	rep := Normalize(Input{
		Findings: []model.Finding{
			{ID: "aws.permission-simulation-unavailable", Resource: "aws_subnet.a", Severity: model.SeverityInfo, AWSError: internal},
			{ID: "aws.permission-simulation-unavailable", Resource: "aws_subnet.b", Severity: model.SeverityInfo, AWSError: internal},
			{ID: "aws.permission-simulation-unavailable", Resource: "aws_subnet.c", Severity: model.SeverityInfo, AWSError: "simulating s3:CreateBucket failed: AccessDenied (HTTP 403)"},
		},
		Coverage: model.Coverage{Resources: []model.ResourceCoverage{planOnly}, AWSFailures: []string{"DescribeVpcs: RequestTimeout", "something nobody has seen before"}},
	})
	got := rep.UnclassifiedAWSErrors()
	if len(got) != 2 {
		t.Fatalf("want 2 distinct unclassified texts, got %d: %q", len(got), got)
	}
	if !slices.IsSorted(got) {
		t.Errorf("texts are not in a stable order: %q", got)
	}
	joined := strings.Join(got, "\n")
	for _, hidden := range []string{"123456789012", "arn:aws"} {
		if strings.Contains(joined, hidden) {
			t.Errorf("the text still has %q:\n%s", hidden, joined)
		}
	}
	for _, want := range []string{"StatusCode: 500", "role/deploy", "<account>", "something nobody has seen before"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the text lost %q:\n%s", want, joined)
		}
	}
	for _, explained := range []string{"AccessDenied", "RequestTimeout"} {
		if strings.Contains(joined, explained) {
			t.Errorf("an error the result already explains (%s) was repeated:\n%s", explained, joined)
		}
	}
}

// An unrecognised error is only logged when the result line itself says "AWS
// returned an unexpected error". When AWS answered other questions, or the
// failure is one the result explains, the text is not repeated.
func TestUnclassifiedAWSErrorsOnlyWhenTheResultLineSaysUnexpected(t *testing.T) {
	planOnly := model.ResourceCoverage{Resource: "aws_subnet.a", Permissions: model.CheckPartialSimulationUnavailable, Conflicts: model.CheckNotApplicable, Quota: model.CheckNotApplicable}
	finding := model.Finding{ID: "aws.permission-simulation-unavailable", Resource: "aws_subnet.a", Severity: model.SeverityInfo, AWSError: "AWS returned an unexpected response while checking the bucket."}
	answered := Normalize(Input{Findings: []model.Finding{finding}, Coverage: model.Coverage{Resources: []model.ResourceCoverage{planOnly}, AWSAnswers: 1}})
	if got := answered.UnclassifiedAWSErrors(); len(got) != 0 {
		t.Errorf("AWS answered a question, so the error is not the headline; got %q", got)
	}
	unanswered := Normalize(Input{Findings: []model.Finding{finding}, Coverage: model.Coverage{Resources: []model.ResourceCoverage{planOnly}}})
	if got := unanswered.UnclassifiedAWSErrors(); len(got) != 1 {
		t.Errorf("AWS answered nothing and the headline is unexpected; want the text, got %q", got)
	}
}

func TestUnclassifiedAWSErrorsIsEmptyWhenEverythingIsExplained(t *testing.T) {
	rep := Normalize(Input{Coverage: model.Coverage{AWSFailures: []string{"DescribeVpcs: RequestTimeout"}}})
	if got := rep.UnclassifiedAWSErrors(); len(got) != 0 {
		t.Errorf("want none, got %q", got)
	}
}

func TestShareableCutsALongText(t *testing.T) {
	got := shareable(strings.Repeat("x", 2000))
	if n := len([]rune(got)); n != 601 {
		t.Errorf("a long text is %d runes, want 600 plus the cut mark", n)
	}
}

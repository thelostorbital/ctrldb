// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// unrelatedDenyAnswer is Google's own answer, recorded on 2 January 2027 with
// its names replaced: may the operator set IAM on a new environment's home
// bucket while a lost environment's two deny policies are on the project?
func unrelatedDenyAnswer(t *testing.T) (map[string]any, sdkBackupDenyAccessTarget) {
	t.Helper()
	raw, err := os.ReadFile("testdata/unrelated-deny-policies.json")
	var answer map[string]any
	if err != nil || json.Unmarshal(raw, &answer) != nil {
		t.Fatal("recorded answer", err)
	}
	bucket := "projects/_/buckets/new-environment-home"
	return answer, sdkBackupDenyAccessTarget{Unselected: true, sdkIAMContextTarget: sdkIAMContextTarget{Account: "operator@example.invalid", Project: "example-project", ProjectNumber: "123456789",
		Probe: IAMProbe{StepID: "backup-iam", Principal: "operator@example.invalid", Permission: "storage.buckets.setIamPolicy", FullResourceName: "//storage.googleapis.com/" + bucket, ResourceName: bucket, ResourceType: "storage.googleapis.com/Bucket", ResourceService: "storage.googleapis.com"}}}
}

const lostTagKey = "tagKeys/700000000000001"

func TestNewBucketGrantBesideALostEnvironmentsDenyPolicies(t *testing.T) {
	parse := func(answer map[string]any, target sdkBackupDenyAccessTarget, tags map[string]string) (backupAccessDecision, *bucketGrantBesideOthers, error) {
		raw, err := json.Marshal(answer)
		if err != nil {
			t.Fatal(err)
		}
		projected, err := projectGoogleBackupDenyAccess(raw, target)
		if err != nil {
			return backupAccessDecision{}, nil, err
		}
		if strings.Contains(string(projected), "lost-writer") || strings.Contains(string(projected), "deniedPrincipals") {
			t.Fatal("kept another environment's policy members")
		}
		return parseBucketGrantBesideOthers(projected, target, tags)
	}
	for name, tags := range map[string]map[string]string{"no tags": {}, "another tag": {"tagKeys/5": "tagValues/6"}} {
		answer, target := unrelatedDenyAnswer(t)
		d, proof, err := parse(answer, target, tags)
		if err != nil || proof == nil || len(proof.Unrelated) != 2 || !strings.HasSuffix(proof.Unrelated[0], "/ctrldb-lost-backup-dr") || !strings.HasSuffix(proof.Unrelated[1], "/ctrldb-lost-backup-home") {
			t.Fatal(name, proof, err)
		}
		// The provider's own state stays what it was.
		if d.Overall != "UNKNOWN_INFO" || d.Deny != "DENY_ACCESS_STATE_UNKNOWN_INFO" || backupAccessMatches(d.Evaluation.Decision, backupAccessGranted) {
			t.Fatal(name, "relabeled the provider's decision", d.Overall, d.Deny)
		}
	}

	policies := func(answer map[string]any) []any {
		return answer["denyPolicyExplanation"].(map[string]any)["explainedResources"].([]any)[0].(map[string]any)["explainedPolicies"].([]any)
	}
	rule := func(answer map[string]any) map[string]any {
		return policies(answer)[1].(map[string]any)["ruleExplanations"].([]any)[0].(map[string]any)
	}
	for name, test := range map[string]struct {
		tags   map[string]string
		change func(map[string]any)
	}{
		"tags were not read":                  {nil, nil},
		"the bucket has the lost tag":         {map[string]string{lostTagKey: "tagValues/700000000000002"}, nil},
		"the bucket has the key, other value": {map[string]string{lostTagKey: "tagValues/9"}, nil},
		"the rule is not about a tag": {map[string]string{}, func(a map[string]any) {
			rule(a)["condition"] = map[string]any{"expression": "resource.name.startsWith('projects/_/buckets/new')"}
		}},
		"the rule has a second condition": {map[string]string{}, func(a map[string]any) {
			c := rule(a)["condition"].(map[string]any)
			c["expression"] = c["expression"].(string) + " || true"
		}},
		"the rule denies": {map[string]string{}, func(a map[string]any) { rule(a)["denyAccessState"] = "DENY_ACCESS_STATE_DENIED" }},
		"the condition failed": {map[string]string{}, func(a map[string]any) {
			rule(a)["conditionExplanation"].(map[string]any)["errors"] = []any{map[string]any{"message": "failed"}}
		}},
		"a rule is not explained": {map[string]string{}, func(a map[string]any) {
			p := policies(a)[1].(map[string]any)
			p["ruleExplanations"] = p["ruleExplanations"].([]any)[:1]
		}},
		"the policy is hidden": {map[string]string{}, func(a map[string]any) {
			p := policies(a)[1].(map[string]any)
			delete(p, "ruleExplanations")
			p["policy"] = map[string]any{"name": p["policy"].(map[string]any)["name"]}
		}},
		"the project guard is unknown": {map[string]string{}, func(a map[string]any) {
			policies(a)[2].(map[string]any)["denyAccessState"] = "DENY_ACCESS_STATE_UNKNOWN_INFO"
		}},
		"a policy denies": {map[string]string{}, func(a map[string]any) {
			policies(a)[2].(map[string]any)["denyAccessState"] = "DENY_ACCESS_STATE_DENIED"
		}},
		"no grant": {map[string]string{}, func(a map[string]any) {
			a["allowPolicyExplanation"] = map[string]any{"allowAccessState": "ALLOW_ACCESS_STATE_NOT_GRANTED"}
			a["overallAccessState"] = "CANNOT_ACCESS"
		}},
		"the boundary is unknown": {map[string]string{}, func(a map[string]any) {
			a["pabPolicyExplanation"] = map[string]any{"principalAccessBoundaryAccessState": "PAB_ACCESS_STATE_UNKNOWN_INFO"}
		}},
	} {
		answer, target := unrelatedDenyAnswer(t)
		if test.change != nil {
			test.change(answer)
		}
		if _, proof, err := parse(answer, target, test.tags); err == nil || proof != nil {
			t.Fatal(name, "accepted")
		}
	}
}

// The regular check of an environment's own backups meets the same policies.
func TestBackupWriterNoDenyBesideALostEnvironmentsDenyPolicies(t *testing.T) {
	target, r, configuration, raw, now := backupWriterFixture(t, BackupHome)
	var w map[string]any
	if json.Unmarshal(raw, &w) != nil {
		t.Fatal("fixture")
	}
	expression := "resource.matchTagId('" + lostTagKey + "', 'tagValues/700000000000002')"
	rule := func(deny, permission string) map[string]any {
		return map[string]any{"deny": deny, "permission": permission, "principal": "MEMBERSHIP_MATCHED", "exceptionPermission": "PERMISSION_PATTERN_NOT_MATCHED", "exceptionPrincipal": "MEMBERSHIP_NOT_MATCHED", "condition": expression, "conditionExplanation": map[string]any{"evaluationStates": []any{map[string]any{"end": len(expression)}}}}
	}
	resource := w["resources"].([]any)[0].(map[string]any)
	resource["policies"] = append(resource["policies"].([]any), map[string]any{"name": "policies/cloudresourcemanager.googleapis.com%2Fprojects%2F" + r.Home.ProjectNumber + "/denypolicies/ctrldb-lost-backup-home", "deny": "DENY_ACCESS_STATE_UNKNOWN_INFO", "policy": nil,
		"rules": []any{rule("DENY_ACCESS_STATE_NOT_DENIED", "PERMISSION_PATTERN_NOT_MATCHED"), rule("DENY_ACCESS_STATE_UNKNOWN_INFO", "PERMISSION_PATTERN_MATCHED")}})
	beside := backupBucketJSON(t, w)
	own := map[string]string{r.Home.TagKeyID: r.Home.TagValueID}
	if _, proof, err := parseBackupWriterNoDeny(beside, target, r, configuration, now, own); err != nil || proof == nil || len(proof.EffectiveTags) != 1 {
		t.Fatal("another environment's policy blocked this one's own check", err)
	}
	for name, tags := range map[string]map[string]string{"tags not read": nil, "lost tag present": {r.Home.TagKeyID: r.Home.TagValueID, lostTagKey: "tagValues/700000000000002"}} {
		if _, proof, err := parseBackupWriterNoDeny(beside, target, r, configuration, now, tags); err == nil || proof != nil {
			t.Fatal(name, "accepted")
		}
	}
	if _, proof, err := parseBackupWriterNoDeny(raw, target, r, configuration, now, own); err != nil || proof.EffectiveTags != nil {
		t.Fatal("an ordinary proof changed", err)
	}
}

func TestEffectiveTagsAreCompleteAndStrict(t *testing.T) {
	const row = `{"tagValue":"tagValues/2","namespacedTagValue":"p/k/v","tagKey":"tagKeys/1","namespacedTagKey":"p/k","tagKeyParentName":"projects/123456789"}`
	for name, test := range map[string]struct {
		pages []string
		want  map[string]string
	}{
		"none":          {[]string{`{}`}, map[string]string{}},
		"one":           {[]string{`{"effectiveTags":[` + row + `]}`}, map[string]string{"tagKeys/1": "tagValues/2"}},
		"two pages":     {[]string{`{"effectiveTags":[` + row + `],"nextPageToken":"n"}`, `{"effectiveTags":[{"tagValue":"tagValues/4","tagKey":"tagKeys/3","inherited":true}]}`}, map[string]string{"tagKeys/1": "tagValues/2", "tagKeys/3": "tagValues/4"}},
		"repeated key":  {[]string{`{"effectiveTags":[` + row + `,` + row + `]}`}, nil},
		"no key":        {[]string{`{"effectiveTags":[{"tagValue":"tagValues/2"}]}`}, nil},
		"bindings":      {[]string{`{"tagBindings":[]}`}, nil},
		"endless pages": {[]string{`{"nextPageToken":"n"}`, `{"nextPageToken":"n"}`}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			r, _ := identityReaderFixture(t, identityUserFixture, identityProjectFixture, 200)
			base, sent := r.base, 0
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "us-central1-cloudresourcemanager.googleapis.com" {
					return base.RoundTrip(req)
				}
				if req.URL.Path != "/v3/effectiveTags" || req.Method != http.MethodGet || req.URL.Query().Get("parent") != "//storage.googleapis.com/projects/_/buckets/new-environment-home" || sent >= len(test.pages) {
					t.Fatal("effective tags request", req.Method, req.URL)
				}
				sent++
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(test.pages[sent-1])), Request: req}, nil
			})
			c, _ := googleSnapshotClientFixture(t, r)
			identity := ancestryIdentity()
			got, err := c.readEffectiveTags(t.Context(), commandContext{account: identity.Account, project: identity.Project, projectNumber: identity.ProjectNumber}, "new-environment-home", "us-central1")
			if (err != nil) != (test.want == nil) || len(got) != len(test.want) {
				t.Fatal(got, err)
			}
			for k, v := range test.want {
				if got[k] != v {
					t.Fatal(got)
				}
			}
		})
	}
}

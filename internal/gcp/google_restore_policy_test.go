// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestGoogleRestorePolicyPreservesBindingTargetAndAdmission(t *testing.T) {
	_, _, approval, _, _ := deploymentControlAccessFixture(t)
	_, in := restoreCreateFixture(t)
	scope := approval.Scope()
	first, err := os.ReadFile("testdata/host-binding-policy-legacy.json")
	if err != nil {
		t.Fatal(err)
	}
	// Only the prior policy and the merged body depend on the provider
	// observation; the rest of the prepared target is the same for every
	// admitted observation.
	var baseline []byte
	for _, fault := range []string{"none", "late etag", "late binding", "malformed", "denied", "identity", "approval", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			var policy map[string]any
			if json.Unmarshal(first, &policy) != nil {
				t.Fatal("policy fixture")
			}
			if fault == "late etag" {
				policy["etag"] = "ACAB"
			}
			if fault == "late binding" {
				policy["bindings"] = append(policy["bindings"].([]any), map[string]any{"role": "roles/browser", "members": []string{"user:late@example.invalid"}})
			}
			second, _ := json.Marshal(policy)
			secondLegacy, err := legacyProjectPolicyJSON(second)
			if err != nil {
				t.Fatal(err)
			}
			if fault == "malformed" {
				second = []byte(`{`)
				secondLegacy = second
			}
			c, sdk := testReadClient(t, "valid", 5*time.Second)
			if os.Mkdir(filepath.Join(sdk, "responses"), 0700) != nil {
				t.Fatal("response directory")
			}
			installIdentitySnapshotSDK(t, c, sdk, "none")
			runtime, err := discoverSDKRuntime(context.Background(), c.boundary, c.identitySnapshotRequest())
			if err != nil {
				t.Fatal(err)
			}
			codes := []int{200, 200}
			if fault == "denied" {
				codes[1] = 403
				second = []byte(`{"error":{"message":"sensitive provider detail"}}`)
			}
			user := strings.ReplaceAll(identityUserFixture, "operator@example.com", scope.Account)
			if fault == "identity" {
				user = strings.ReplaceAll(user, scope.Account, "foreign@example.invalid")
			}
			reader, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			calls := projectPolicyResponses(t, reader, projectPolicyBindings, []string{string(first), string(second)}, codes)
			c.googleIdentity = reader
			c.reuseIdentities()
			candidate := approval
			if fault == "approval" {
				candidate = control.DeploymentApproval{}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			actual := c.restoreOperations(ctx, runtime, candidate, nil, nil, in, func(string) {}, func() { t.Fatal("read marked mutation ambiguous") })
			initialAllowed := fault != "identity" && fault != "approval"
			if initialAllowed {
				got, err := actual.policy()
				if err != nil || !bytes.Equal(got, first) {
					t.Fatal("initial restore policy", err)
				}
			}
			if fault == "canceled" {
				cancel()
			}
			provider := &restoreProvider{t: t, project: scope.Project, now: fixedClock(), resources: map[string]json.RawMessage{}, records: map[string]any{}}
			ops := provider.ops()
			ops.policy = actual.policy
			var target []byte
			create := ops.create
			ops.create = func(step string, insert restoreInsert) ([]byte, time.Time, time.Time, error) {
				if insert.HostAccess == nil || !bytes.Equal(insert.HostAccess.PriorPolicy, secondLegacy) {
					t.Fatal("latest policy bytes missing from prepared target")
				}
				// The body is the latest prior policy merged with the
				// requested binding, rendered canonically.
				_, wanted, err := hostReadMergedPolicy(insert.HostAccess.Project, secondLegacy, insert.HostAccess.Binding)
				if err != nil {
					t.Fatal(err)
				}
				body, err := iamRenderPolicyDocument(wanted)
				if err != nil || !bytes.Equal(insert.HostAccess.Body, body) {
					t.Fatal("prepared policy body is not the canonical merge", err)
				}
				stable := *insert.HostAccess
				stable.PriorPolicy, stable.Body = nil, nil
				target, _ = json.Marshal(stable)
				return create(step, insert)
			}
			state := restoreTargetState{ServiceAccount: in.account}
			err = state.createBinding(ops, in)
			valid := fault == "none" || fault == "late etag" || fault == "late binding"
			if (err == nil) != valid {
				t.Fatal("restore admission", err)
			}
			if valid {
				if len(provider.creates) != 1 || len(state.Inventory) != 1 {
					t.Fatal("binding creation/readback not completed exactly once")
				}
				if baseline == nil {
					baseline = target
				} else if !bytes.Equal(target, baseline) {
					t.Fatal("canonical restore binding target changed")
				}
				if fault != "none" && bytes.Equal(secondLegacy, first) {
					t.Fatal("drift fixture unchanged")
				}
			} else if len(provider.creates) != 0 || len(target) != 0 {
				t.Fatal("failed observation authorized creation")
			}
			count := 2
			if fault == "canceled" {
				count = 1
			}
			if !initialAllowed {
				count = 0
			}
			log := strings.Join(providerCommandLog(t, sdk), "\n")
			if *calls != count || strings.Contains(log, "projects get-iam-policy") || strings.Contains(log, "sdk-identity") {
				t.Fatal("count or legacy fallback", *calls, count)
			}
			for _, verb := range []string{" set-iam-policy ", " create ", " delete "} {
				if strings.Contains(log, verb) {
					t.Fatal("policy read mutated provider")
				}
			}
		})
	}
}

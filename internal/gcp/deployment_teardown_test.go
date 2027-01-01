// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// tdProvider simulates the recorded resources as currently observed. Every
// read and removal is logged so tests prove order, identity checks and that
// nothing is retried.
type tdProvider struct {
	now                 time.Time
	resources           map[string]map[string]any
	objects             []map[string]any
	log                 []string
	records             []string
	failRemove          string
	lingering           string
	opError             bool
	protectionOperation map[string]any
}

func tdKey(kind, name string) string { return kind + "|" + name }

func (m *tdProvider) ops() teardownOperations {
	return teardownOperations{
		now: func() time.Time { return m.now },
		wait: func(_ context.Context, d time.Duration) error {
			m.now = m.now.Add(d)
			return nil
		},
		stage: func(string) {},
		read: func(t teardownTarget) (teardownObservation, error) {
			m.log = append(m.log, "read:"+t.Kind)
			switch t.Kind {
			case "compute-operation":
				op := map[string]any{"name": t.Name, "status": "DONE"}
				if m.protectionOperation != nil && m.protectionOperation["name"] == t.Name {
					op = m.protectionOperation
				}
				if m.opError {
					op["error"] = map[string]any{"errors": []any{"x"}}
				}
				raw, _ := json.Marshal(op)
				return teardownObservation{true, raw}, nil
			case "objects":
				raw, _ := json.Marshal(map[string]any{"objects": m.objects})
				return teardownObservation{true, raw}, nil
			}
			v, ok := m.resources[tdKey(t.Kind, t.Name)]
			if !ok {
				return teardownObservation{}, nil
			}
			raw, _ := json.Marshal(v)
			return teardownObservation{true, raw}, nil
		},
		remove: func(step string, t teardownTarget) ([]byte, error) {
			m.log = append(m.log, "remove:"+step)
			if m.failRemove == step {
				return nil, errors.New("synthetic uncertain outcome")
			}
			switch t.Kind {
			case "object":
				for i, o := range m.objects {
					if o["name"] == t.Name && o["generation"] == t.Generation {
						m.objects = append(m.objects[:i], m.objects[i+1:]...)
						break
					}
				}
				return []byte(`{}`), nil
			case "project-binding":
				var policy map[string]any
				_ = json.Unmarshal(t.Body, &policy)
				policy["etag"], policy["version"] = "BwX1", returnedPolicyVersion(policy["bindings"])
				m.resources[tdKey("project-policy", t.Name)] = policy
				return []byte(`{}`), nil
			}
			if t.Kind == "compute-instance-protection" {
				if step != m.lingering {
					m.resources[tdKey("compute-instance", t.Name)]["deletionProtection"] = false
				}
			} else if step != m.lingering {
				delete(m.resources, tdKey(t.Kind, t.Name))
			}
			if t.Kind == "compute-instance-protection" {
				m.protectionOperation = map[string]any{"name": "operation-" + step, "status": "DONE", "targetId": t.Name, "clientOperationId": t.RequestID, "user": t.Account, "zone": "https://www.googleapis.com/compute/v1/projects/" + t.Project + "/zones/" + t.Scope}
				return json.Marshal(m.protectionOperation)
			}
			if _, compute := teardownComputeScope[t.Kind]; compute {
				return []byte(`{"name":"operation-` + step + `","targetId":"` + t.Name + `"}`), nil
			}
			return []byte(`{}`), nil
		},
		record: func(kind string, _ any) error {
			m.records = append(m.records, kind)
			return nil
		},
	}
}

func tdFixture() (*tdProvider, provision.TeardownReview) {
	review := provision.TeardownReview{Account: "operator@example.com", Project: "example-project", Resources: []provision.TeardownResource{
		{Kind: "compute-firewall-application", Step: "application-firewall", Name: "ctrldb-staging-app", ID: "7001"},
		{Kind: "transfer-job", Step: "dr-transfer-job", Name: "transferJobs/ctrldb-staging-dr-0a1b2c3d4e5f", ID: "2026-10-07T01:00:00Z"},
		{Kind: "compute-instance", Step: "instance", Name: "ctrldb-staging", ID: "7006", Location: "asia-south1-a", Created: "2026-10-07T00:00:00Z"},
		{Kind: "project-binding", Step: "host-metrics-binding", Name: "projects/example-project/roles/ctrldbHostMetrics_x", ID: "serviceAccount:host@example-project.iam.gserviceaccount.com"},
		{Kind: "iam-role", Step: "host-metrics-role", Name: "projects/example-project/roles/ctrldbHostMetrics_x", ID: "projects/example-project/roles/ctrldbHostMetrics_x"},
		{Kind: "bucket", Step: "backup", Name: "example-project-ctrldb-backup", ID: "1700000000000001"},
		{Kind: "secret", Step: "access-ca", Name: "projects/example-project/secrets/ctrldb-staging-mongodb-ca", ID: "2026-10-07T00:30:00Z"},
		{Kind: "service-account", Step: "host-identity", Name: "host@example-project.iam.gserviceaccount.com", ID: "104000000000000000001"},
		{Kind: "compute-network", Step: "network", Name: "ctrldb-staging", ID: "7010"},
	}}
	m := &tdProvider{now: time.Date(2026, 10, 7, 4, 0, 0, 0, time.UTC), resources: map[string]map[string]any{
		tdKey("compute-firewall", "7001"):               {"id": "7001", "name": "ctrldb-staging-app"},
		tdKey("transfer-job", review.Resources[1].Name): {"name": review.Resources[1].Name, "status": "ENABLED", "creationTime": "2026-10-07T01:00:00Z"},
		tdKey("compute-instance", "7006"):               {"id": "7006", "name": "ctrldb-staging", "creationTimestamp": "2026-10-07T00:00:00Z", "zone": "https://www.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a", "deletionProtection": false, "disks": []any{}},
		tdKey("project-policy", "example-project"): {"etag": "BwX0", "version": 3, "bindings": []any{
			map[string]any{"role": "roles/viewer", "members": []any{"user:keep@example.com"}},
			map[string]any{"role": review.Resources[3].Name, "members": []any{review.Resources[3].ID}},
		}},
		tdKey("iam-role", review.Resources[4].Name):       {"name": review.Resources[4].Name, "etag": "BwX0"},
		tdKey("bucket", review.Resources[5].Name):         {"name": review.Resources[5].Name, "generation": "1700000000000001", "metageneration": "4"},
		tdKey("secret", review.Resources[6].Name):         {"name": "projects/123456789012/secrets/ctrldb-staging-mongodb-ca", "createTime": "2026-10-07T00:30:00Z", "etag": `"1"`},
		tdKey("service-account", "104000000000000000001"): {"uniqueId": "104000000000000000001", "email": "host@example-project.iam.gserviceaccount.com"},
		tdKey("compute-network", "7010"):                  {"id": "7010", "name": "ctrldb-staging"},
	}, objects: []map[string]any{{"name": "staging/a.pbm.json", "generation": "11"}, {"name": "staging/a.pbm.json", "generation": "12"}}}
	return m, review
}

func TestTeardownDeletesRecordedIncarnationsInOrderOnce(t *testing.T) {
	m, review := tdFixture()
	got, err := runTeardown(context.Background(), m.ops(), review)
	if err != nil {
		t.Fatal(err, m.log)
	}
	var removes []string
	for _, entry := range m.log {
		if step, ok := strings.CutPrefix(entry, "remove:"); ok {
			removes = append(removes, step)
		}
	}
	want := []string{"application-firewall", "dr-transfer-job", "instance", "host-metrics-binding", "host-metrics-role", "backup-object-00001", "backup-object-00002", "backup", "access-ca", "host-identity", "network"}
	if strings.Join(removes, ",") != strings.Join(want, ",") || len(got) != len(review.Resources) {
		t.Fatal(removes, got)
	}
	for _, outcome := range got {
		if outcome.State != "deleted" {
			t.Fatal(outcome)
		}
	}
	policy := m.resources[tdKey("project-policy", "example-project")]
	bindings := policy["bindings"].([]any)
	if len(bindings) != 1 || bindings[0].(map[string]any)["role"] != "roles/viewer" {
		t.Fatal("unrelated bindings changed", bindings)
	}
	if strings.Count(strings.Join(m.records, ","), "-verified") != len(review.Resources) || !strings.Contains(strings.Join(m.records, ","), "backup-objects") {
		t.Fatal(m.records)
	}
}

func TestTeardownRecordsAlreadyAbsentWithoutDeleting(t *testing.T) {
	m, review := tdFixture()
	delete(m.resources, tdKey("compute-firewall", "7001"))
	m.resources[tdKey("transfer-job", review.Resources[1].Name)]["status"] = "DELETED"
	m.resources[tdKey("iam-role", review.Resources[4].Name)]["deleted"] = true
	got, err := runTeardown(context.Background(), m.ops(), review)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range []int{0, 1, 4} {
		if got[i].State != "absent" || strings.Contains(strings.Join(m.log, ","), "remove:"+review.Resources[i].Step+",") {
			t.Fatal(got[i], m.log)
		}
	}
}

func TestTeardownStopsWithoutRetryOrSubstitution(t *testing.T) {
	cases := map[string]struct {
		setup   func(*tdProvider, provision.TeardownReview)
		removes int
	}{
		"foreign firewall": {func(m *tdProvider, r provision.TeardownReview) {
			m.resources[tdKey("compute-firewall", "7001")]["name"] = "other"
		}, 0},
		"replaced bucket": {func(m *tdProvider, r provision.TeardownReview) {
			m.resources[tdKey("bucket", r.Resources[5].Name)]["generation"] = "9"
		}, 5},
		"recreated secret": {func(m *tdProvider, r provision.TeardownReview) {
			m.resources[tdKey("secret", r.Resources[6].Name)]["createTime"] = "2026-10-08T00:00:00Z"
		}, 8},
		"uncertain delete":   {func(m *tdProvider, r provision.TeardownReview) { m.failRemove = "instance" }, 3},
		"lingering resource": {func(m *tdProvider, r provision.TeardownReview) { m.lingering = "dr-transfer-job" }, 2},
		"operation error":    {func(m *tdProvider, r provision.TeardownReview) { m.opError = true }, 1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			m, review := tdFixture()
			tc.setup(m, review)
			if _, err := runTeardown(context.Background(), m.ops(), review); !errors.Is(err, errTeardown) {
				t.Fatal(err)
			}
			if got := strings.Count(strings.Join(m.log, ","), "remove:"); got != tc.removes {
				t.Fatal(got, m.log)
			}
		})
	}
}

func TestTeardownPolicyEditRemovesOnlyTheRecordedMember(t *testing.T) {
	policy := `{"etag":"BwX0","version":3,"bindings":[{"role":"r","members":["serviceAccount:a","serviceAccount:b"]},{"role":"other","members":["serviceAccount:a"]}]}`
	updated, found, err := teardownWithoutMember([]byte(policy), "r", "serviceAccount:a")
	if err != nil || !found || string(updated) != `{"bindings":[{"members":["serviceAccount:b"],"role":"r"},{"members":["serviceAccount:a"],"role":"other"}],"etag":"BwX0","version":3}` {
		t.Fatal(string(updated), found, err)
	}
	if _, found, err := teardownWithoutMember([]byte(policy), "r", "serviceAccount:c"); err != nil || found {
		t.Fatal("absent member reported present")
	}
}

// returnedPolicyVersion is the version Google returns for a policy: 3 only
// while a binding has a condition, whatever a write asked for.
func returnedPolicyVersion(bindings any) int {
	entries, _ := bindings.([]any)
	for _, entry := range entries {
		if binding, _ := entry.(map[string]any); binding["condition"] != nil {
			return 3
		}
	}
	return 1
}

func TestTeardownAcceptsThePolicyAfterItsLastCondition(t *testing.T) {
	r := provision.TeardownResource{Kind: "project-binding", Name: "projects/example-project/roles/host", ID: "serviceAccount:host@example-project.iam.gserviceaccount.com"}
	const owner = `{"role":"roles/owner","members":["user:operator@example.com"]}`
	read := func(version, bindings string) (teardownCurrent, error) {
		return teardownIdentify(r, teardownObservation{Exists: true, Resource: json.RawMessage(`{"etag":"BwX0",` + version + `"bindings":[` + bindings + `]}`)})
	}
	host := `{"role":"` + r.Name + `","members":["` + r.ID + `"]}`
	conditional := `{"role":"roles/viewer","members":["user:other@example.com"],"condition":{"title":"t","expression":"true"}}`
	for name, test := range map[string]struct {
		version, bindings string
		present, refused  bool
	}{
		"the last condition is gone":      {`"version":1,`, owner, false, false},
		"another condition remains":       {`"version":3,`, owner + "," + conditional, false, false},
		"still present, no condition":     {`"version":1,`, owner + "," + host, true, false},
		"a condition cannot be version 1": {`"version":1,`, owner + "," + conditional, false, true},
		"no version":                      {``, owner, false, true},
		"an unknown version":              {`"version":2,`, owner, false, true},
	} {
		got, err := read(test.version, test.bindings)
		if (err != nil) != test.refused || got.present != test.present {
			t.Fatal(name, got.present, err)
		}
		if got.present {
			target, err := teardownDeleteTarget(teardownTarget{Account: "operator@example.com", Project: "example-project", Kind: "project-policy", Name: "example-project"}, r, got)
			if err != nil || !strings.Contains(string(target.Body), `"version":3`) {
				t.Fatal(name, "a write must ask for version 3", string(target.Body), err)
			}
		}
	}
}

func TestTeardownTargetsAreClosed(t *testing.T) {
	base := teardownTarget{Account: "operator@example.com", Project: "example-project"}
	valid := []teardownTarget{
		{Kind: "compute-disk", Name: "7007", Scope: "asia-south1-a", RequestID: "0f8fad5b-d9cb-469f-a165-70867728950e"},
		{Kind: "secret", Name: "projects/p/secrets/s", Etag: `"1"`},
		{Kind: "bucket", Name: "b", Metageneration: "4"},
		{Kind: "object", Bucket: "b", Name: "o", Generation: "11"},
		{Kind: "service-account", Name: "104000000000000000001"},
		{Kind: "project-binding", Name: "example-project", Body: json.RawMessage(`{"etag":"e","version":3,"bindings":[]}`)},
	}
	for _, v := range valid {
		v.Account, v.Project = base.Account, base.Project
		if !v.validDelete() {
			t.Fatal("refused", v)
		}
	}
	invalid := []teardownTarget{
		{Kind: "compute-disk", Name: "data-disk", Scope: "asia-south1-a", RequestID: "0f8fad5b-d9cb-469f-a165-70867728950e"},
		{Kind: "compute-disk", Name: "7007", Scope: "asia-south1", RequestID: "0f8fad5b-d9cb-469f-a165-70867728950e"},
		{Kind: "compute-disk", Name: "7007", Scope: "asia-south1-a"},
		{Kind: "secret", Name: "projects/p/secrets/s"},
		{Kind: "bucket", Name: "b"},
		{Kind: "service-account", Name: "host@example-project.iam.gserviceaccount.com"},
		{Kind: "project-binding", Name: "other-project", Body: json.RawMessage(`{"etag":"e","version":3,"bindings":[]}`)},
		{Kind: "project-binding", Name: "example-project", Body: json.RawMessage(`{"version":3,"bindings":[]}`)},
		{Kind: "control-bucket", Name: "b"},
	}
	for _, v := range invalid {
		v.Account, v.Project = base.Account, base.Project
		if v.validDelete() {
			t.Fatal("accepted", v)
		}
	}
}

func TestTeardownProtectionTransitionRequiresVerifiedDisable(t *testing.T) {
	for _, failure := range []string{"", "uncertain", "still-protected", "missing-protection", "changed-created", "wrong-zone", "auto-delete", "missing-auto-delete", "poll-wrong-target", "poll-wrong-request", "poll-wrong-user", "poll-wrong-zone", "disappeared"} {
		t.Run(failure, func(t *testing.T) {
			m, review := tdFixture()
			vm := review.Resources[2]
			protect := vm
			protect.Kind, protect.Step = "compute-instance-protection", "instance-protection"
			review.Resources = []provision.TeardownResource{protect, vm}
			observed := m.resources[tdKey("compute-instance", vm.ID)]
			observed["deletionProtection"] = true
			switch failure {
			case "uncertain":
				m.failRemove = protect.Step
			case "still-protected":
				m.lingering = protect.Step
			case "missing-protection":
				delete(observed, "deletionProtection")
			case "changed-created":
				observed["creationTimestamp"] = "2026-10-08T00:00:00Z"
			case "wrong-zone":
				observed["zone"] = "zones/other"
			case "auto-delete":
				observed["disks"] = []any{map[string]any{"autoDelete": true}}
			case "missing-auto-delete":
				observed["disks"] = []any{map[string]any{}}
			}
			ops := m.ops()
			read := ops.read
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "compute-operation" && m.protectionOperation != nil {
					switch failure {
					case "poll-wrong-target":
						m.protectionOperation["targetId"] = "9999"
					case "poll-wrong-request":
						m.protectionOperation["clientOperationId"] = "other"
					case "poll-wrong-user":
						m.protectionOperation["user"] = "other@example.com"
					case "poll-wrong-zone":
						m.protectionOperation["zone"] = "other"
					case "disappeared":
						delete(m.resources, tdKey("compute-instance", vm.ID))
					}
				}
				return read(target)
			}
			got, err := runTeardown(context.Background(), ops, review)
			if failure == "" {
				if err != nil || len(got) != 2 || got[0].State != "protection-disabled" || got[1].State != "deleted" {
					t.Fatal(got, err, m.log)
				}
				return
			}
			if err == nil {
				t.Fatal("unsafe transition accepted", got)
			}
			for _, entry := range m.log {
				if entry == "remove:instance" {
					t.Fatal("deleted after failed protection check", m.log)
				}
			}
			if strings.Count(strings.Join(m.log, ","), "remove:instance-protection") > 1 {
				t.Fatal("retried", m.log)
			}
			if failure == "missing-protection" || failure == "changed-created" || failure == "wrong-zone" || failure == "auto-delete" || failure == "missing-auto-delete" {
				if strings.Contains(strings.Join(m.log, ","), "remove:") {
					t.Fatal("mutation after failed validation", m.log)
				}
			}
		})
	}
}

func TestTeardownProtectedInstanceNeedsSeparateReviewedStep(t *testing.T) {
	m, review := tdFixture()
	review.Resources = review.Resources[2:3]
	m.resources[tdKey("compute-instance", "7006")]["deletionProtection"] = true
	if _, err := runTeardown(context.Background(), m.ops(), review); err == nil || strings.Contains(strings.Join(m.log, ","), "remove:") {
		t.Fatal(err, m.log)
	}
}

func TestTeardownInstanceRequiresOriginalReviewedDisks(t *testing.T) {
	for _, failure := range []string{"", "foreign-attachment", "auto-delete", "missing-auto-delete", "replaced-disk", "wrong-created", "foreign-user", "wrong-zone", "missing-disk", "duplicate-attachment"} {
		t.Run(failure, func(t *testing.T) {
			m, review := tdFixture()
			vm := review.Resources[2]
			disk := provision.TeardownResource{Kind: "compute-disk", Step: "data-disk", Name: "ctrldb-staging-data", ID: "7007", Location: vm.Location, Created: vm.Created}
			review.Resources = []provision.TeardownResource{vm, disk}
			prefix := "https://www.googleapis.com/compute/v1/projects/example-project/zones/asia-south1-a"
			attached := map[string]any{"source": prefix + "/disks/" + disk.Name, "autoDelete": false}
			m.resources[tdKey("compute-instance", vm.ID)]["disks"] = []any{attached}
			d := map[string]any{"id": disk.ID, "name": disk.Name, "creationTimestamp": disk.Created, "zone": prefix, "users": []string{prefix + "/instances/" + vm.Name}}
			m.resources[tdKey("compute-disk", disk.ID)] = d
			switch failure {
			case "foreign-attachment":
				attached["source"] = prefix + "/disks/foreign"
			case "auto-delete":
				attached["autoDelete"] = true
			case "missing-auto-delete":
				delete(attached, "autoDelete")
			case "replaced-disk":
				d["id"] = "9999"
			case "wrong-created":
				d["creationTimestamp"] = "2026-10-08T00:00:00Z"
			case "foreign-user":
				d["users"] = []string{prefix + "/instances/foreign"}
			case "wrong-zone":
				d["zone"] = prefix + "-other"
			case "missing-disk":
				delete(m.resources, tdKey("compute-disk", disk.ID))
			case "duplicate-attachment":
				m.resources[tdKey("compute-instance", vm.ID)]["disks"] = []any{attached, attached}
			}
			got, err := runTeardown(context.Background(), m.ops(), review)
			if failure == "" {
				if err != nil || len(got) != 2 {
					t.Fatal(got, err, m.log)
				}
				return
			}
			if err == nil || strings.Contains(strings.Join(m.log, ","), "remove:") {
				t.Fatal("unsafe disk state accepted", err, m.log)
			}
		})
	}
}

func TestTeardownAlreadyDisabledProtectionIsVerifiedWithoutMutation(t *testing.T) {
	m, review := tdFixture()
	r := review.Resources[2]
	r.Kind, r.Step = "compute-instance-protection", "instance-protection"
	review.Resources = []provision.TeardownResource{r}
	got, err := runTeardown(context.Background(), m.ops(), review)
	if err != nil || len(got) != 1 || got[0].State != "already-disabled" || strings.Contains(strings.Join(m.log, ","), "remove:") || strings.Count(strings.Join(m.log, ","), "read:compute-instance") != 2 {
		t.Fatal(got, err, m.log)
	}
}

// A just-created account is listed before IAM answers a read of it by ID (live
// attempt 162). The first read waits for it; a listed account is never taken
// as absent, and one that never becomes readable stops the teardown.
func TestTeardownWaitsForListedAccountToBecomeReadable(t *testing.T) {
	for name, refusals := range map[string]int{"settles": 3, "never readable": 1000} {
		t.Run(name, func(t *testing.T) {
			m, review := tdFixture()
			ops := m.ops()
			base, accountReads := ops.read, 0
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "service-account" {
					if accountReads++; accountReads <= refusals {
						return teardownObservation{}, errTeardownAccountListed
					}
				}
				return base(target)
			}
			_, err := runTeardown(context.Background(), ops, review)
			removed := strings.Contains(strings.Join(m.log, ","), "remove:host-identity")
			if refusals == 3 {
				if err != nil || !removed || accountReads < 4 {
					t.Fatal(err, removed, accountReads, m.log)
				}
				return
			}
			if !errors.Is(err, errTeardown) || removed || accountReads > int(teardownAccountSettleT/teardownPoll)+1 {
				t.Fatal(err, removed, accountReads)
			}
		})
	}
}

func TestTeardownSettleReadIsBoundedWithoutClockProgress(t *testing.T) {
	now := time.Date(2026, 12, 17, 5, 47, 0, 0, time.UTC)
	reads, waits := 0, 0
	_, err := teardownSettleRead(context.Background(), func() time.Time { return now }, func(context.Context, time.Duration) error { waits++; return nil }, func(teardownTarget) (teardownObservation, error) {
		reads++
		return teardownObservation{}, errTeardownAccountListed
	}, teardownTarget{})
	if !errors.Is(err, errTeardownAccountListed) || reads != int(teardownAccountSettleT/teardownPoll)+1 || waits != reads-1 {
		t.Fatal(err, reads, waits)
	}
	reads = 0
	_, err = teardownSettleRead(context.Background(), func() time.Time { return now }, func(context.Context, time.Duration) error { return nil }, func(teardownTarget) (teardownObservation, error) {
		reads++
		return teardownObservation{}, errTeardown
	}, teardownTarget{})
	if !errors.Is(err, errTeardown) || reads != 1 {
		t.Fatal("other errors are not repeated", err, reads)
	}
}

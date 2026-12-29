// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

// restoreProvider is a synthetic provider for the rehearsal's creations: it
// answers each insertion once, follows compute operations and serves numeric
// ID reads of what it created.
type restoreProvider struct {
	t         *testing.T
	project   string
	now       time.Time
	resources map[string]json.RawMessage
	creates   []string
	records   map[string]any
	objects   []RestoreObject
	policy    map[string]any
	nextID    int
	disks     []string
	// fault edits one created compute readback or copy reply by step.
	fault func(step string, resource map[string]any)
}

func (p *restoreProvider) key(kind, name string) string { return kind + "/" + name }

func (p *restoreProvider) id() string {
	p.nextID++
	return fmt.Sprintf("%d", 5000+p.nextID)
}

func (p *restoreProvider) put(kind, name string, v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		p.t.Fatal(err)
	}
	p.resources[p.key(kind, name)] = raw
}

func (p *restoreProvider) ops() restoreOperations {
	return restoreOperations{
		now:   func() time.Time { return p.now },
		wait:  func(context.Context, time.Duration) error { p.now = p.now.Add(5 * time.Second); return nil },
		stage: func(string) {},
		read: func(t teardownTarget) (teardownObservation, error) {
			kind, name := t.Kind, t.Name
			if kind == "compute-firewall" {
				kind = "compute-firewall-admin"
			}
			if kind == "project-policy" {
				raw, _ := json.Marshal(p.policy)
				return teardownObservation{Exists: true, Resource: raw}, nil
			}
			raw, ok := p.resources[p.key(kind, name)]
			return teardownObservation{Exists: ok, Resource: raw}, nil
		},
		list:   func() ([]RestoreObject, error) { return slices.Clone(p.objects), nil },
		policy: func() ([]byte, error) { return json.Marshal(p.policy) },
		create: p.create,
		record: func(kind string, value any) error {
			if _, dup := p.records[kind]; dup {
				p.t.Fatal("record written twice", kind)
			}
			p.records[kind] = value
			return nil
		},
		requestID: func() (string, error) { return fmt.Sprintf("11111111-2222-4333-8444-%012d", len(p.creates)+1), nil },
	}
}

func (p *restoreProvider) create(step string, i restoreInsert) ([]byte, time.Time, time.Time, error) {
	if !i.valid() {
		p.t.Fatal("invalid insertion dispatched", step)
	}
	if slices.Contains(p.creates, step) {
		p.t.Fatal("insertion repeated", step)
	}
	p.creates = append(p.creates, step)
	sent := p.now
	received := sent.Add(time.Second)
	p.now = received
	if b := i.Bootstrap; b != nil {
		raw, _ := json.Marshal(bootstrapObjectObservation{Bucket: b.Bucket, Name: b.Object, Generation: "1700000000000009", Size: fmt.Sprint(b.Size), CRC32C: b.CRC32C, MD5Hash: b.MD5, ContentType: "application/octet-stream"})
		return raw, sent, received, nil
	}
	name := func(body []byte) string {
		var b struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(body, &b) != nil {
			p.t.Fatal("body name")
		}
		return b.Name
	}
	compute := "https://www.googleapis.com/compute/v1/projects/" + p.project
	operation := func(scope, field, collection, resource, account, request string) []byte {
		id := p.id()
		op := map[string]any{"kind": "compute#operation", "id": p.id(), "name": "operation-" + id, "selfLink": scope + "/operations/operation-" + id, "targetId": id, "targetLink": scope + "/" + collection + "/" + resource, "operationType": "insert", "status": "DONE", "user": account, "insertTime": sent, "startTime": sent, "endTime": sent, "clientOperationId": request, "progress": 100}
		if field != "" {
			op[field] = scope
		}
		readback := map[string]any{"id": id, "name": resource, "creationTimestamp": sent.Format(time.RFC3339Nano), "selfLink": scope + "/" + collection + "/" + resource}
		if field != "" {
			readback[field] = scope
		}
		switch collection {
		case "firewalls":
			readback["targetServiceAccounts"], readback["direction"] = []string{"ctrldb-rst-1a2b3c4d@" + p.project + ".iam.gserviceaccount.com"}, "INGRESS"
		case "addresses":
			readback["address"], readback["addressType"], readback["subnetwork"] = "10.20.0.10", "INTERNAL", compute+"/regions/us-central1/subnetworks/ctrldb-staging-restore"
		case "disks":
			readback["sourceImageId"] = "8001"
			p.disks = append(p.disks, resource)
		case "instances":
			readback["deletionProtection"] = true
			readback["serviceAccounts"] = []map[string]any{{"email": "ctrldb-rst-1a2b3c4d@" + p.project + ".iam.gserviceaccount.com"}}
			readback["networkInterfaces"] = []map[string]any{{"subnetwork": compute + "/regions/us-central1/subnetworks/ctrldb-staging-restore", "networkIP": "10.20.0.10"}}
			readback["disks"] = []map[string]any{{"source": scope + "/disks/" + p.disks[0], "autoDelete": false}, {"source": scope + "/disks/" + p.disks[1], "autoDelete": false}}
		}
		if collection == "instances" {
			for key, raw := range p.resources {
				if strings.HasPrefix(key, "compute-disk/") {
					var disk map[string]any
					_ = json.Unmarshal(raw, &disk)
					disk["users"] = []string{scope + "/instances/" + resource}
					p.resources[key], _ = json.Marshal(disk)
				}
			}
		}
		if p.fault != nil {
			p.fault(step, readback)
		}
		kind := map[string]string{"firewalls": "compute-firewall-admin", "addresses": "compute-address", "disks": "compute-disk", "instances": "compute-instance"}[collection]
		p.put(kind, id, readback)
		p.put("compute-operation", "operation-"+id, map[string]any{"name": "operation-" + id, "status": "DONE"})
		raw, _ := json.Marshal(op)
		return raw
	}
	switch {
	case i.Identity != nil:
		var body provisionedIdentityBody
		_ = json.Unmarshal(i.Identity.Body, &body)
		email := body.AccountID + "@" + p.project + ".iam.gserviceaccount.com"
		w := map[string]any{"email": email, "name": "projects/" + p.project + "/serviceAccounts/" + email, "projectId": p.project, "uniqueId": "123456789012345678901", "etag": "MDEwMjE5MjA=", "displayName": body.ServiceAccount.DisplayName, "description": body.ServiceAccount.Description}
		p.put("service-account", "123456789012345678901", map[string]any{"uniqueId": "123456789012345678901", "email": email})
		raw, _ := json.Marshal(w)
		return raw, sent, received, nil
	case i.Storage != nil && i.Storage.Kind == "bucket":
		p.put("bucket", i.Storage.Bucket, map[string]any{"name": i.Storage.Bucket, "generation": "1800000000000001", "metageneration": "1"})
		raw, _ := json.Marshal(map[string]any{"schema": "RestoreStorageV1", "account": i.Storage.Account, "project": i.Storage.Project, "kind": "bucket", "bucket": i.Storage.Bucket, "prefix": "", "location": i.Storage.Location, "labels": i.Storage.Labels, "created": map[string]any{"name": i.Storage.Bucket, "generation": "1800000000000001"}})
		return raw, sent, received, nil
	case i.Storage != nil && i.Storage.Kind == "copy":
		var source RestoreObject
		for _, o := range p.objects {
			if o.Name == i.Storage.Name && o.Generation == i.Storage.Generation {
				source = o
			}
		}
		copied := map[string]any{"bucket": i.Storage.Destination, "name": source.Name, "size": source.Size, "crc32c": source.CRC32C, "generation": "1900000000000001", "timeCreated": received}
		if p.fault != nil {
			p.fault(step, copied)
		}
		target, _ := json.Marshal(i.Storage)
		var reply map[string]any
		_ = json.Unmarshal(target, &reply)
		reply["schema"], reply["copy"] = "RestoreStorageV1", copied
		raw, _ := json.Marshal(reply)
		return raw, sent, received, nil
	case i.Storage != nil && i.Storage.Kind == "grant":
		raw, _ := json.Marshal(map[string]any{"schema": "RestoreStorageV1", "account": i.Storage.Account, "project": i.Storage.Project, "kind": "grant", "bucket": i.Storage.Bucket, "prefix": "", "member": i.Storage.Member, "policy": map[string]any{"bindings": []map[string]any{{"role": "roles/storage.legacyBucketOwner", "members": []string{"projectOwner:" + p.project}}, {"role": "roles/storage.objectAdmin", "members": []string{i.Storage.Member}}}}})
		return raw, sent, received, nil
	case i.HostAccess != nil && i.HostAccess.Kind == "host-read-role":
		var body provision.HostReadRoleBody
		_ = json.Unmarshal(i.HostAccess.Body, &body)
		name := "projects/" + p.project + "/roles/" + body.RoleID
		p.put("iam-role", name, map[string]any{"name": name, "etag": "BwX0"})
		raw, _ := json.Marshal(map[string]any{"name": name, "includedPermissions": body.Role.IncludedPermissions, "title": body.Role.Title})
		return raw, sent, received, nil
	case i.HostAccess != nil:
		var policy map[string]any
		_ = json.Unmarshal(i.HostAccess.Body, &policy)
		policy["etag"] = "BwYnewetag="
		p.policy = policy
		raw, _ := json.Marshal(projectPolicySDKResponse(policy))
		return raw, sent, received, nil
	case i.Firewall != nil:
		return operation(compute+"/global", "", "firewalls", name(i.Firewall.Body), i.Firewall.Account, i.Firewall.RequestID), sent, received, nil
	case i.Address != nil:
		return operation(compute+"/regions/"+i.Address.Region, "region", "addresses", name(i.Address.Body), i.Address.Account, i.Address.RequestID), sent, received, nil
	case i.Disk != nil:
		return operation(compute+"/zones/"+i.Disk.Zone, "zone", "disks", name(i.Disk.Body), i.Disk.Account, i.Disk.RequestID), sent, received, nil
	case i.Instance != nil:
		return operation(compute+"/zones/"+i.Instance.Zone, "zone", "instances", name(i.Instance.Body), i.Instance.Account, i.Instance.RequestID), sent, received, nil
	}
	p.t.Fatal("unexpected insertion", step)
	return nil, time.Time{}, time.Time{}, nil
}

func restoreCreateFixture(t *testing.T) (*restoreProvider, restoreCreateInput) {
	t.Helper()
	plan, _, _ := plannedCostFixture(t, func(m map[string]any) {
		host := m["spec"].(map[string]any)["host"].(map[string]any)
		host["serviceAccount"] = "ctrldb-rst-1a2b3c4d@" + m["spec"].(map[string]any)["gcp"].(map[string]any)["project"].(string) + ".iam.gserviceaccount.com"
	})
	requests, err := restoreTargetRequests(plan, fixedClock())
	if err != nil {
		t.Fatal(err)
	}
	if requests.boot.ExpectedImage == nil {
		t.Fatal("reviewed boot image missing")
	}
	requests.boot.ExpectedImage.ID = "8001"
	p := &restoreProvider{t: t, project: requests.instance.Project, now: fixedClock(), resources: map[string]json.RawMessage{}, records: map[string]any{}}
	p.put("compute-network", "2001", map[string]any{"id": "2001", "name": "ctrldb-staging-vpc"})
	p.put("compute-subnetwork", "2003", map[string]any{"id": "2003", "name": "ctrldb-staging-restore"})
	p.policy = map[string]any{"version": 3, "etag": "BwYoldetag=", "bindings": []map[string]any{{"role": "roles/owner", "members": []string{"user:admin@example.invalid"}}}}
	base := fixedClock().Add(-24 * time.Hour)
	for i, name := range []string{"r1/ctrldb-0123456789abcdef01234567.pbm.json", "r1/ctrldb-0123456789abcdef01234567/rs0/metadata.json.s2", "r1/pbmPitr/rs0/20261011/a.oplog.s2"} {
		p.objects = append(p.objects, RestoreObject{Bucket: "example-project-ctrldb-home", Name: name, Size: fmt.Sprint(100 * (i + 1)), CRC32C: "AAAAAA==", Generation: fmt.Sprintf("170000000000000%d", i+1), TimeCreated: base})
	}
	in := restoreCreateInput{
		base:     teardownTarget{Account: "operator@example.invalid", Project: p.project},
		requests: requests,
		network:  provision.TeardownResource{Kind: "compute-network", Step: "network", Name: "ctrldb-staging-vpc", ID: "2001"},
		subnet:   provision.TeardownResource{Kind: "compute-subnetwork", Step: "restore-subnet", Name: "ctrldb-staging-restore", ID: "2003", Location: "us-central1"},
		account:  "ctrldb-rst-1a2b3c4d@" + p.project + ".iam.gserviceaccount.com",
		address:  "10.20.0.10",
		bucket:   restoreStorageTarget{Account: "operator@example.invalid", Project: p.project, Kind: "bucket", Bucket: p.project + "-ctrldb-rst1a2b3c4d", Location: "us-central1", Labels: map[string]string{"managed-by": "ctrldb", "purpose": "restore-rehearsal"}},
		home:     "example-project-ctrldb-home", prefix: "r1/",
		backup:       provision.RestoreBackup{Name: "ctrldb-0123456789abcdef01234567", MetadataObject: "r1/ctrldb-0123456789abcdef01234567.pbm.json", MetadataGeneration: "1700000000000001"},
		maxCopyBytes: 1 << 20,
		executable:   testBootstrapExecutable, projectNumber: "123456789012",
	}
	return p, in
}

func TestRestoreTargetCreatesEachResourceOnceAndRecordsItsIncarnation(t *testing.T) {
	p, in := restoreCreateFixture(t)
	state, err := createRestoreTarget(context.Background(), p.ops(), in)
	if err != nil {
		t.Fatal(err)
	}
	var steps []string
	for _, r := range state.Inventory {
		steps = append(steps, r.Step)
	}
	if want := []string{"restore-identity", "restore-bucket", "restore-firewall", "restore-address", "restore-boot-disk", "restore-data-disk", "restore-instance", "restore-read-role", "restore-read-binding"}; !slices.Equal(steps, want) {
		t.Fatal("inventory", steps)
	}
	wantCreates := []string{"restore-identity", "restore-bucket", "restore-copy-00001", "restore-copy-00002", "restore-copy-00003", "restore-firewall", "restore-address", "restore-boot-disk", "restore-data-disk", "restore-instance", "restore-bootstrap-object", "restore-read-role", "restore-read-binding", "restore-bucket-grant"}
	if !slices.Equal(p.creates, wantCreates) {
		t.Fatal("dispatch order", p.creates)
	}
	for _, kind := range []string{"restore-target-verified", "restore-copy-listing", "restore-copy-verified", "restore-bucket-grant-verified", "restore-instance-verified"} {
		if p.records[kind] == nil {
			t.Fatal("record missing", kind)
		}
	}
	if len(state.Copied) != 3 || state.Instance.ID == "" || state.ServiceAccount != in.account {
		t.Fatal("state", state)
	}
	var cleanup []string
	for _, r := range restoreCleanupOrder(state.Inventory) {
		cleanup = append(cleanup, r.Step)
	}
	if want := []string{"restore-instance-protection", "restore-instance", "restore-data-disk", "restore-boot-disk", "restore-address", "restore-firewall", "restore-read-binding", "restore-read-role", "restore-bucket", "restore-identity"}; !slices.Equal(cleanup, want) {
		t.Fatal("cleanup order", cleanup)
	}
	bindings, _ := json.Marshal(p.policy["bindings"])
	if !strings.Contains(string(bindings), "roles/owner") || !strings.Contains(string(bindings), "serviceAccount:"+in.account) {
		t.Fatal("binding replaced other bindings", string(bindings))
	}
}

func TestRestoreTargetStopsAndKeepsCreatedResourcesForCleanup(t *testing.T) {
	for name, c := range map[string]struct {
		fault    func(step string, resource map[string]any)
		edit     func(*restoreProvider, *restoreCreateInput)
		last     string
		creates  int
		inventry int
	}{
		"missing protection": {fault: func(step string, r map[string]any) {
			if step == "restore-instance" {
				delete(r, "deletionProtection")
			}
		}, last: "restore-instance", creates: 10, inventry: 7},
		"automatic disk deletion": {fault: func(step string, r map[string]any) {
			if step == "restore-instance" {
				r["disks"].([]map[string]any)[0]["autoDelete"] = true
			}
		}, last: "restore-instance", creates: 10, inventry: 7},
		"missing creation": {fault: func(step string, r map[string]any) {
			if step == "restore-instance" {
				delete(r, "creationTimestamp")
			}
		}, last: "restore-instance", creates: 10, inventry: 7},
		"old creation": {fault: func(step string, r map[string]any) {
			if step == "restore-instance" {
				r["creationTimestamp"] = fixedClock().Add(-time.Hour).Format(time.RFC3339Nano)
			}
		}, last: "restore-instance", creates: 10, inventry: 7},
		"external address": {fault: func(step string, r map[string]any) {
			if step == "restore-instance" {
				r["networkInterfaces"].([]map[string]any)[0]["accessConfigs"] = []map[string]any{{"natIP": "203.0.113.5"}}
			}
		}, last: "restore-instance", creates: 10, inventry: 7},
		"source subnet": {fault: func(step string, r map[string]any) {
			if step == "restore-address" {
				r["subnetwork"] = "projects/p/regions/us-central1/subnetworks/ctrldb-staging-main"
			}
		}, last: "restore-address", creates: 7, inventry: 4},
		"foreign image": {fault: func(step string, r map[string]any) {
			if step == "restore-boot-disk" {
				r["sourceImageId"] = "9999"
			}
		}, last: "restore-boot-disk", creates: 8, inventry: 5},
		"corrupt copy": {fault: func(step string, r map[string]any) {
			if step == "restore-copy-00002" {
				r["crc32c"] = "BBBBBB=="
			}
		}, last: "restore-copy-00002", creates: 4, inventry: 2},
		"backup gone":     {edit: func(p *restoreProvider, _ *restoreCreateInput) { p.objects = p.objects[1:] }, last: "restore-bucket", creates: 2, inventry: 2},
		"backup replaced": {edit: func(p *restoreProvider, _ *restoreCreateInput) { p.objects[0].Generation = "1700000000000009" }, last: "restore-bucket", creates: 2, inventry: 2},
		"over budget":     {edit: func(_ *restoreProvider, in *restoreCreateInput) { in.maxCopyBytes = 100 }, last: "restore-bucket", creates: 2, inventry: 2},
		"network replaced": {edit: func(p *restoreProvider, _ *restoreCreateInput) {
			p.put("compute-network", "2001", map[string]any{"id": "2001", "name": "other-vpc"})
		}, creates: 0, inventry: 0},
	} {
		t.Run(name, func(t *testing.T) {
			p, in := restoreCreateFixture(t)
			p.fault = c.fault
			if c.edit != nil {
				c.edit(p, &in)
			}
			state, err := createRestoreTarget(context.Background(), p.ops(), in)
			if !errors.Is(err, errRestoreCreate) {
				t.Fatal("unsafe creation accepted", err)
			}
			if len(p.creates) != c.creates || (c.creates > 0 && p.creates[len(p.creates)-1] != c.last) || len(state.Inventory) != c.inventry {
				t.Fatal("stop point", p.creates, len(state.Inventory))
			}
			if p.records["restore-target-verified"] != nil {
				t.Fatal("completion recorded after a stop")
			}
		})
	}
}

func TestRestoreCreatedTargetCanBeCleanedWithVerifiedProtectionTransition(t *testing.T) {
	p, in := restoreCreateFixture(t)
	state, err := createRestoreTarget(context.Background(), p.ops(), in)
	if err != nil {
		t.Fatal(err)
	}
	m := restoreCleanupFixture(t, p, in)
	review := provision.TeardownReview{Account: in.base.Account, Project: in.base.Project, Resources: restoreCleanupOrder(state.Inventory)}
	got, err := runTeardown(context.Background(), m.ops(), review)
	if err != nil {
		t.Fatal(err, m.log)
	}
	if len(got) != len(state.Inventory)+1 || got[0].State != "protection-disabled" || got[1].Kind != "compute-instance" || got[1].State != "deleted" {
		t.Fatal(got)
	}
	// The project deletion guard denies bucket deletion: the copy bucket is
	// emptied and kept, never removed.
	retained := 0
	for _, o := range got {
		if o.Step == "restore-bucket" {
			retained++
			if o.Kind != teardownBucketContents || o.State != "emptied-retained" || !validTeardownOutcomeState(o) {
				t.Fatal("copy bucket not emptied and retained", o)
			}
		} else if o.State == "emptied-retained" {
			t.Fatal("other resource retained", o)
		}
	}
	if retained != 1 || slices.Contains(m.log, "remove:restore-bucket") {
		t.Fatal("copy bucket deleted", m.log)
	}
	for _, r := range review.Resources {
		if strings.HasPrefix(r.Kind, "compute-") && r.Created == "" {
			t.Fatal("cleanup lost original creation time", r)
		}
	}
	if strings.Count(strings.Join(m.log, ","), "remove:restore-instance-protection") != 1 {
		t.Fatal("protection dispatch count", m.log)
	}
}

func restoreCleanupFixture(t *testing.T, p *restoreProvider, in restoreCreateInput) *tdProvider {
	t.Helper()
	m := &tdProvider{now: p.now, resources: map[string]map[string]any{}}
	for key, raw := range p.resources {
		kind, name, _ := strings.Cut(key, "/")
		if kind == "compute-firewall-admin" {
			kind = "compute-firewall"
		}
		var value map[string]any
		if json.Unmarshal(raw, &value) != nil {
			t.Fatal("fixture decode")
		}
		m.resources[tdKey(kind, name)] = value
	}
	m.resources[tdKey("project-policy", in.base.Project)] = p.policy

	return m
}

func TestRestoreUnverifiedVMIsNotUnprotectedOrDeleted(t *testing.T) {
	for _, field := range []string{"creationTimestamp", "deletionProtection", "disks"} {
		t.Run(field, func(t *testing.T) {
			p, in := restoreCreateFixture(t)
			p.fault = func(step string, value map[string]any) {
				if step == "restore-instance" {
					delete(value, field)
				}
			}
			state, err := createRestoreTarget(context.Background(), p.ops(), in)
			if err == nil {
				t.Fatal("invalid VM accepted")
			}
			m := restoreCleanupFixture(t, p, in)
			review := provision.TeardownReview{Account: in.base.Account, Project: in.base.Project, Resources: restoreCleanupOrder(state.Inventory)}
			if _, err := runTeardown(context.Background(), m.ops(), review); err == nil || strings.Contains(strings.Join(m.log, ","), "remove:") {
				t.Fatal("unverified VM cleanup dispatched", err, m.log)
			}
		})
	}
}

// A creation that was dispatched and answered, but whose answer does not
// identify what it created, may have left a resource outside the cleanup
// inventory: the rehearsal is marked uncertain so the lock stays held.
func TestRestoreTargetMarksAnUnidentifiedCreationUncertain(t *testing.T) {
	for _, step := range []string{"restore-identity", "restore-bucket", "restore-firewall", "restore-instance", "restore-read-role"} {
		t.Run(step, func(t *testing.T) {
			p, in := restoreCreateFixture(t)
			ops := p.ops()
			create := ops.create
			ops.create = func(s string, i restoreInsert) ([]byte, time.Time, time.Time, error) {
				raw, sent, received, err := create(s, i)
				if s == step {
					raw = []byte(`{}`)
				}
				return raw, sent, received, err
			}
			uncertain := 0
			ops.uncertain = func() { uncertain++ }
			_, err := createRestoreTarget(context.Background(), ops, in)
			if !errors.Is(err, errRestoreCreate) || uncertain != 1 || p.creates[len(p.creates)-1] != step {
				t.Fatal("unidentified creation not marked uncertain", err, uncertain, p.creates)
			}
		})
	}
	p, in := restoreCreateFixture(t)
	ops := p.ops()
	uncertain := 0
	ops.uncertain = func() { uncertain++ }
	if _, err := createRestoreTarget(context.Background(), ops, in); err != nil || uncertain != 0 {
		t.Fatal("identified creations marked uncertain", err, uncertain)
	}
}

// Live attempt 162: IAM refused the by-ID readback of the new restore account
// while the project list showed it. The readback waits for the account; one
// that never becomes readable stops creation with the account inventoried.
func TestRestoreIdentityReadbackWaitsForListedAccount(t *testing.T) {
	for name, refusals := range map[string]int{"settles": 2, "never readable": 1000} {
		t.Run(name, func(t *testing.T) {
			p, in := restoreCreateFixture(t)
			ops := p.ops()
			base, accountReads := ops.read, 0
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "service-account" {
					if accountReads++; accountReads <= refusals {
						return teardownObservation{}, errTeardownAccountListed
					}
				}
				return base(target)
			}
			state, err := createRestoreTarget(context.Background(), ops, in)
			if refusals == 2 {
				if err != nil || state.ServiceAccount != in.account || p.creates[0] != "restore-identity" || len(slices.DeleteFunc(slices.Clone(p.creates), func(s string) bool { return s != "restore-identity" })) != 1 {
					t.Fatal(err, state.ServiceAccount, p.creates)
				}
				return
			}
			if !errors.Is(err, errRestoreCreate) || !strings.Contains(err.Error(), "restore-identity") || len(p.creates) != 1 || len(state.Inventory) != 1 || state.Inventory[0].Step != "restore-identity" || accountReads > int(teardownAccountSettleT/teardownPoll)+1 {
				t.Fatal(err, p.creates, state.Inventory, accountReads)
			}
		})
	}
}

// Live attempt 167: IAM answered the first by-ID readback of the new restore
// account 404, then served it two seconds later. A missing answer is re-read
// within the settle bound; an account that never appears stops creation with
// the account inventoried.
func TestRestoreIdentityReadbackWaitsForMissingNewAccount(t *testing.T) {
	for name, missing := range map[string]int{"settles": 1, "never readable": 1000} {
		t.Run(name, func(t *testing.T) {
			p, in := restoreCreateFixture(t)
			ops := p.ops()
			base, accountReads := ops.read, 0
			ops.read = func(target teardownTarget) (teardownObservation, error) {
				if target.Kind == "service-account" {
					if accountReads++; accountReads <= missing {
						return teardownObservation{Exists: false, Resource: json.RawMessage("null")}, nil
					}
				}
				return base(target)
			}
			state, err := createRestoreTarget(context.Background(), ops, in)
			if missing == 1 {
				if err != nil || state.ServiceAccount != in.account || len(slices.DeleteFunc(slices.Clone(p.creates), func(s string) bool { return s != "restore-identity" })) != 1 {
					t.Fatal(err, state.ServiceAccount, p.creates)
				}
				return
			}
			if !errors.Is(err, errRestoreCreate) || !strings.Contains(err.Error(), "restore-identity") || len(p.creates) != 1 || len(state.Inventory) != 1 || state.Inventory[0].Step != "restore-identity" || accountReads > int(teardownAccountSettleT/teardownPoll)+1 {
				t.Fatal(err, p.creates, state.Inventory, accountReads)
			}
		})
	}
}

// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/provision"
)

func growthOriginalRouterRecords(t *testing.T, s *diskGrowthSource) growthRouterTarget {
	t.Helper()
	at := approvedAt(s.approval).Add(time.Second)
	requests, err := s.plan.NetworkRequests(at)
	if err != nil {
		t.Fatal("network requests", err)
	}
	var request provision.NetworkCreationRequest
	for _, r := range requests {
		if r.ResourceID == "router" {
			request = r
		}
	}
	var body provisionedRouterBody
	if json.Unmarshal(request.Body, &body) != nil {
		t.Fatal("body")
	}
	id := "11111111-2222-4333-8444-555555555555"
	target := sdkRouterInsertTarget{s.inputs.Account, s.inputs.Project, s.inputs.Region, id, s.instance.target.NetworkID, []string{s.instance.target.SubnetID, "3003"}, request.Body}
	if !target.valid() {
		t.Fatal("target")
	}
	scope := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/regions/" + target.Region
	raw := growthSourceJSON(t, map[string]any{"id": "4002", "name": "operation-fictional-router", "selfLink": scope + "/operations/operation-fictional-router", "targetId": "4001", "targetLink": scope + "/routers/" + body.Name, "operationType": "insert", "status": "DONE", "user": target.Account, "insertTime": at, "endTime": at.Add(time.Millisecond), "clientOperationId": id, "kind": "compute#operation", "progress": 100, "region": scope})
	submission, err := parseRouterSubmission(raw, target, at, at.Add(2*time.Millisecond))
	if err != nil {
		t.Fatal("submission", err)
	}
	var op routerSubmissionWire
	if json.Unmarshal(raw, &op) != nil {
		t.Fatal("operation")
	}
	var router map[string]any
	if json.Unmarshal(request.Body, &router) != nil {
		t.Fatal("router")
	}
	router["network"] = "https://www.googleapis.com/compute/v1/" + body.Network
	router["id"], router["selfLink"], router["region"], router["creationTimestamp"] = "4001", scope+"/routers/"+body.Name, scope, at
	canonical, err := matchProvisionedRouter(growthSourceJSON(t, router), submission, op)
	if err != nil {
		t.Fatal("router readback", err)
	}
	ips, err := parseRouterNATIPs(growthSourceJSON(t, map[string]any{"result": []any{map[string]any{"natName": body.NATs[0].Name, "natIpInfoMappings": []any{map[string]string{"natIp": "203.0.113.11", "usage": "IN_USE", "mode": "AUTO"}}}}}), body.NATs[0].Name)
	if err != nil {
		t.Fatal("NAT addresses", err)
	}
	prep := growthRouterPreparation{Schema: "DeploymentRouterPreparationV1", Scope: s.approval.Scope(), Target: target, Dependencies: json.RawMessage(`[]`), ValidUntil: at.Add(time.Minute)}
	preparation := growthSourceJSON(t, prep)
	proof := growthSourceJSON(t, growthRouterProof{"DeploymentRouterVerifiedV1", s.approval.Scope(), backupHash(preparation), backupHash(raw), raw, growthSourceJSON(t, growthRouterReadback{canonical, ips, prep.Dependencies, s.number}), at.Add(3 * time.Millisecond)})
	var instance growthInstanceIntent
	if json.Unmarshal(s.files["deployment-instance-"+s.approval.Scope().OperationID+"-instance.intent.json"], &instance) != nil {
		t.Fatal("instance")
	}
	intent := growthInstanceIntent{Schema: "DeploymentRouterIntentV1", Scope: s.approval.Scope(), Request: request, RequestID: id, DispatchedAt: at, AuthorizedUntil: prep.ValidUntil, Ownership: growthSourceOwner(t, s.approval, at.Add(-time.Millisecond)), Preparation: preparation, ParentCreation: instance.ParentCreation}
	prefix := "deployment-router-" + s.approval.Scope().OperationID + "-router"
	growthSourceWrite(t, s.directory, prefix+".intent.json", intent)
	growthSourceWrite(t, s.directory, prefix+".result.json", growthCreationResult{"DeploymentRouterResultV1", id, raw, true, at.Add(2 * time.Millisecond)})
	growthSourceWrite(t, s.directory, prefix+".verification.json", growthVerificationAttempt{"DeploymentRouterVerificationAttemptV1", id, proof, true, at.Add(4 * time.Millisecond)})
	growthSourceWrite(t, s.directory, prefix+".verified.json", growthCreationVerified{"DeploymentRouterVerifiedV1", id, proof, growthSourceOwner(t, s.approval, at.Add(2*time.Millisecond))})
	return growthRouterTarget{submission, op, canonical, body.NATs[0].Name}
}

func TestDiskGrowthOriginalRouterRequiresCreationAndVerification(t *testing.T) {
	dir, a, now := growthSourceFixture(t)
	source, err := readDiskGrowthSource(dir, a.Scope().OperationID, now)
	if err != nil {
		t.Fatal(err)
	}
	want := growthOriginalRouterRecords(t, source)
	got, err := source.originalRouter()
	if err != nil || got.submission.routerID != want.submission.routerID || !sameGrowthRecord(json.RawMessage(got.router), json.RawMessage(want.router)) || got.natName != want.natName {
		t.Fatal("original router", err)
	}
	prefix := "deployment-router-" + a.Scope().OperationID + "-router"
	originals := map[string][]byte{}
	for _, suffix := range []string{"intent", "result", "verification", "verified"} {
		originals[suffix] = source.files[prefix+"."+suffix+".json"]
	}
	for _, fault := range []string{"missing", "scope", "request", "failed", "unverified", "response", "readback", "target", "expired", "owner", "proof time", "dependency", "parent", "prior", "unknown", "duplicate"} {
		t.Run(fault, func(t *testing.T) {
			defer func() {
				for suffix, raw := range originals {
					if os.WriteFile(filepath.Join(dir.Path(), prefix+"."+suffix+".json"), raw, 0600) != nil {
						t.Fatal("restore")
					}
				}
			}()
			var intent growthInstanceIntent
			var result growthCreationResult
			var attempt growthVerificationAttempt
			var verified growthCreationVerified
			var proof growthRouterProof
			var prep growthRouterPreparation
			if json.Unmarshal(originals["intent"], &intent) != nil || json.Unmarshal(originals["result"], &result) != nil || json.Unmarshal(originals["verification"], &attempt) != nil || json.Unmarshal(originals["verified"], &verified) != nil || json.Unmarshal(verified.Proof, &proof) != nil || json.Unmarshal(intent.Preparation, &prep) != nil {
				t.Fatal("fixture")
			}
			switch fault {
			case "scope":
				intent.Scope.OperationID = "op-9999999999999999"
			case "request":
				intent.Request.Body = json.RawMessage(`{}`)
			case "failed":
				result.TransportSucceeded = false
			case "unverified":
				attempt.Succeeded = false
			case "response":
				result.Response = []byte(strings.Replace(string(result.Response), "4001", "4999", 1))
			case "readback":
				proof.Readback = json.RawMessage(`{}`)
			case "target":
				prep.Target.NetworkID = "9999"
			case "expired":
				prep.ValidUntil = intent.DispatchedAt
			case "owner":
				verified.Ownership = json.RawMessage(`{}`)
			case "proof time":
				proof.ObservedAt = result.ReceivedAt.Add(-time.Nanosecond)
			case "dependency":
				prep.Dependencies = json.RawMessage(`[{}]`)
			case "parent":
				intent.ParentCreation = json.RawMessage(`[]`)
			case "prior":
				intent.PriorCreationSHA256 = strings.Repeat("a", 64)
			}
			intent.Preparation = growthSourceJSON(t, prep)
			proof.PreparationSHA256 = backupHash(intent.Preparation)
			proof.ResponseSHA256 = backupHash(result.Response)
			verified.Proof = growthSourceJSON(t, proof)
			attempt.Evidence = verified.Proof
			for suffix, value := range map[string]any{"intent": intent, "result": result, "verification": attempt, "verified": verified} {
				raw := growthSourceJSON(t, value)
				if suffix == "result" {
					if fault == "unknown" {
						raw = append([]byte(`{"extra":true,`), raw[1:]...)
					}
					if fault == "duplicate" {
						raw = append([]byte(`{"TransportSucceeded":true,`), raw[1:]...)
					}
				}
				if os.WriteFile(filepath.Join(dir.Path(), prefix+"."+suffix+".json"), raw, 0600) != nil {
					t.Fatal("write")
				}
			}
			if fault == "missing" {
				if os.Remove(filepath.Join(dir.Path(), prefix+".result.json")) != nil {
					t.Fatal("remove")
				}
			}
			fresh, e := readDiskGrowthSource(dir, a.Scope().OperationID, now)
			if e != nil {
				t.Fatal(e)
			}
			if v, e := fresh.originalRouter(); e == nil || v.submission.routerID != "" {
				t.Fatal("invalid original router accepted")
			}
			if source.unchanged() {
				t.Fatal("changed source undetected")
			}
		})
	}
}

// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/thelostorbital/ctrldb/internal/provision"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoogleDiskLabelIAMConnected(t *testing.T) {
	fastGoogleContextQuota(t)
	faults := []string{"none", "denied", "unknown", "second drift", "tuple", "missing boundary", "duplicate", "quota", "unavailable", "expired", "clock reversed", "canceled", "deadline", "identity", "final identity", "invalid", "wrong zone", "wrong name", "wrong parent", "wrong permission", "oversize", "trailing", "forbidden", "absent", "redirect"}
	for _, key := range strings.Fields("accessTuple principal fullResourceName permission conditionContext resource name service type overallAccessState allowPolicyExplanation allowAccessState denyPolicyExplanation denyAccessState pabPolicyExplanation principalAccessBoundaryAccessState") {
		faults = append(faults, "alias "+key)
	}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			now := fixedClock()
			target := diskLabelIAMTarget{"operator@example.com", "example-project", "us-central1-a", "test-disk"}
			common := commandContext{account: target.Account, project: target.Project, projectNumber: "123456789", zone: target.Zone}
			user := identityUserFixture
			if fault == "identity" {
				user = `{"email":"foreign@example.com","verified_email":true}`
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			c, _ := googleSnapshotClientFixture(t, r)
			c.clock = func() time.Time { return now }
			base := r.base
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			quotaRefused := false
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					if fault == "final identity" && calls == 2 && req.URL.Host == "cloudresourcemanager.googleapis.com" {
						return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.ReplaceAll(identityProjectFixture, "123456789", "987654321"))), Request: req}, nil
					}
					return base.RoundTrip(req)
				}
				if fault == "quota" && !quotaRefused {
					// Another client in the project used the shared per-minute quota.
					quotaRefused = true
					return &http.Response{StatusCode: 429, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":{"code":429,"message":"quota"}}`)), Request: req}, nil
				}
				calls++
				if calls > 2 {
					t.Fatal("unexpected retry")
				}
				p := diskLabelIAMProbe(target)
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil || input.Tuple.Principal != p.Principal || input.Tuple.Resource != p.FullResourceName || input.Tuple.Permission != p.Permission || input.Tuple.Context.Resource.Name != p.ResourceName || input.Tuple.Context.Resource.Service != "compute.googleapis.com" || input.Tuple.Context.Resource.Type != iamResourceTypeDisk || req.Header.Get("X-Goog-User-Project") != target.Project || req.Header.Get("Authorization") != "Bearer fictional-access" {
					t.Fatal("changed insertion context or credentials")
				}
				overall, allow, deny, pab := "CAN_ACCESS", "ALLOW_ACCESS_STATE_GRANTED", "DENY_ACCESS_STATE_NOT_DENIED", "PAB_ACCESS_STATE_ALLOWED"
				if fault == "denied" {
					overall, allow = "CANNOT_ACCESS", "ALLOW_ACCESS_STATE_NOT_GRANTED"
				}
				if fault == "unknown" {
					overall, pab = "UNKNOWN_INFO", "PAB_ACCESS_STATE_UNKNOWN_INFO"
				}
				if fault == "second drift" && calls == 2 {
					pab = "PAB_ACCESS_STATE_NOT_ENFORCED"
				}
				raw := googleContextProvider(t, sdkIAMContextTarget{Probe: p}, overall, allow, deny, pab)
				if strings.HasPrefix(fault, "alias ") {
					key := strings.TrimPrefix(fault, "alias ")
					original := `"` + key + `":`
					if strings.Count(raw, original) != 1 {
						t.Fatal("fixture does not contain exactly one target field")
					}
					alias := `"` + strings.ToUpper(key[:1]) + key[1:] + `":`
					raw = strings.Replace(raw, original, alias, 1)
				}
				status := 200
				switch fault {
				case "wrong zone":
					raw = strings.ReplaceAll(raw, target.Zone, "us-central1-b")
				case "wrong name":
					raw = strings.ReplaceAll(raw, target.Name, "other-disk")
				case "wrong parent":
					raw = strings.ReplaceAll(raw, target.Project, "foreign-project")
				case "wrong permission":
					raw = strings.ReplaceAll(raw, "compute.disks.setLabels", "compute.disks.delete")
				case "oversize":
					raw = strings.Repeat(" ", readStdoutLimit+1)
				case "trailing":
					raw += `{}`
				case "forbidden":
					status = 403
				case "absent":
					status = 404
				case "redirect":
					status = 302
				case "tuple":
					raw = strings.ReplaceAll(raw, `compute.googleapis.com/Disk"`, `compute.googleapis.com/Network"`)
				case "missing boundary":
					raw = strings.ReplaceAll(raw, `"principalAccessBoundaryAccessState":"PAB_ACCESS_STATE_ALLOWED"`, ``)
				case "duplicate":
					raw = strings.Replace(raw, `"overallAccessState":`, `"overallAccessState":"CAN_ACCESS","overallAccessState":`, 1)
				case "unavailable":
					status = 503
				case "expired":
					now = now.Add(time.Hour)
				case "clock reversed":
					now = now.Add(-time.Second)
				case "canceled":
					cancel()
				case "deadline":
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(raw)), Request: req}, nil
			})
			c.googleIdentity = r
			if fault == "deadline" {
				c.commandTimeout = 10 * time.Millisecond
			}
			input := target
			if fault == "invalid" {
				input.Name = "../foreign"
			}
			got, err := c.readDiskLabelIAM(ctx, common, input, fixedClock().Add(time.Minute))
			if fault == "none" || fault == "quota" || fault == "denied" || fault == "unknown" {
				if err != nil || calls != 2 {
					t.Fatal("lost observation", err, calls)
				}
				wantOverall, wantAllow, wantPAB := "CAN_ACCESS", "GRANTED", "ALLOWED"
				if fault == "denied" {
					wantOverall, wantAllow = "CANNOT_ACCESS", "NOT_GRANTED"
				}
				if fault == "unknown" {
					wantOverall, wantPAB = "UNKNOWN_INFO", "UNKNOWN_INFO"
				}
				want, parseErr := parseDiskLabelIAM([]byte(diskLabelFixture(t, target, wantOverall, wantAllow, "NOT_DENIED", wantPAB)), target)
				if parseErr != nil || got != want {
					t.Fatal("canonical evidence changed", parseErr)
				}
			} else if err == nil || got != (diskLabelIAMWire{}) {
				t.Fatal("unsafe evidence accepted")
			}
			if (fault == "identity" || fault == "invalid") && calls != 0 {
				t.Fatal("invalid target reached IAM")
			}
			if fault == "quota" && !quotaRefused {
				t.Fatal("quota refusal not exercised")
			}
			if (fault == "unavailable" || strings.HasPrefix(fault, "alias ")) && calls != 1 {
				t.Fatal("retried failed observation")
			}
		})
	}
}

// Explicit read-only provider compatibility probe; never creates a disk.
func TestGoogleDiskLabelIAMInstalled(t *testing.T) {
	path := os.Getenv("CTRLDB_TEST_DISK_LABEL_IAM_TARGET")
	if path == "" {
		t.Skip("explicit insertion-context observation not configured")
	}
	raw, err := os.ReadFile(path)
	var input struct {
		Target        diskLabelIAMTarget `json:"target"`
		ProjectNumber string             `json:"projectNumber"`
	}
	if err != nil || len(raw) > 64<<10 || decodeProviderJSON(raw, &input, false) != nil || !input.Target.valid() || input.ProjectNumber == "" {
		t.Fatal("invalid target")
	}
	filename := os.Getenv("CTRLDB_TEST_GOOGLE_ADC")
	if filename == "" {
		t.Fatal("explicit ADC required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	reader := newGoogleIdentityReader(filename)
	first, err := reader.diskLabelIAM(ctx, input.Target, input.ProjectNumber)
	if err != nil {
		t.Fatal("live first observation", err)
	}
	second, err := reader.diskLabelIAM(ctx, input.Target, input.ProjectNumber)
	if err != nil || string(first) != string(second) {
		t.Fatal("live observation drift", err)
	}
	if _, err := parseDiskLabelIAM(second, input.Target); err != nil {
		t.Fatal("live context invalid", err)
	}
	t.Log("two canonical exact insertion-context observations agree; no disk creation or IAM changes")
}

func TestGooglePlannedDiskPermissions(t *testing.T) {
	fastGoogleContextQuota(t)
	for _, fault := range []string{"boot", "data", "missing source", "missing absence", "wrong disk absence", "expired", "canceled", "denied", "unknown", "provider failure", "drift", "appeared", "boundary denied", "boundary unknown", "boundary missing", "boundary drift"} {
		t.Run(fault, func(t *testing.T) {
			c, sdk, r, _ := publicBootSourceClient(t)
			c.evidenceTTL = 30 * time.Second
			observed, err := c.ObservePublicBootSource(context.Background(), r)
			if err != nil {
				t.Fatal(err)
			}
			plan := plannedSourceFixture(t, observed)
			source, err := c.RevalidatePlannedBootSource(context.Background(), plan)
			if err != nil {
				t.Fatal(err)
			}
			id := "boot-disk"
			if fault == "data" {
				id = "data-disk"
			}
			scriptResponse(t, sdk, "compute_disks_list", "[]", 0)
			absence, err := c.ObservePlannedDiskAbsence(context.Background(), plan, id)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			switch fault {
			case "missing source":
				source = PlannedBootSource{}
			case "missing absence":
				absence = PlannedDiskAbsence{}
			case "wrong disk absence":
				absence.resourceID = "data-disk"
			case "expired":
				c.clock = func() time.Time { return fixedClock().Add(30 * time.Second) }
			case "canceled":
				cancel()
			case "appeared":
				req, _ := plan.DiskRequest(id, fixedClock())
				var body provisionedDiskBody
				_ = json.Unmarshal(req.Body, &body)
				link := "https://www.googleapis.com/compute/v1/projects/" + req.Project + "/zones/" + req.Zone
				scriptResponse(t, sdk, "compute_disks_list", `[{"name":"`+body.Name+`","zone":"`+link+`","selfLink":"`+link+`/disks/`+body.Name+`"}]`, 0)
			}
			projectRaw := strings.ReplaceAll(projectIAMResult("CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED"), "compute.networks.create", "compute.disks.create")
			switch fault {
			case "boundary denied":
				projectRaw = strings.ReplaceAll(projectIAMResult("CANNOT_ACCESS", "GRANTED", "NOT_DENIED", "NOT_ALLOWED"), "compute.networks.create", "compute.disks.create")
			case "boundary unknown":
				projectRaw = strings.ReplaceAll(projectIAMResult("UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO"), "compute.networks.create", "compute.disks.create")
			case "boundary missing":
				projectRaw = strings.ReplaceAll(projectRaw, `,"boundary":"PAB_ACCESS_STATE_ALLOWED"`, "")
			}
			python := filepath.Join(t.TempDir(), "python")
			program := "#!/bin/sh\nprintf '%s' '" + projectRaw + "'\n"
			if fault == "boundary drift" {
				unknown := strings.ReplaceAll(projectIAMResult("UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO"), "compute.networks.create", "compute.disks.create")
				program = "#!/bin/sh\nif [ -f \"$CLOUDSDK_CONFIG/disk-pab-once\" ]; then printf '%s' '" + unknown + "'; else touch \"$CLOUDSDK_CONFIG/disk-pab-once\"; printf '%s' '" + projectRaw + "'; fi\n"
			}
			req, _ := plan.DiskRequest(id, fixedClock())
			var diskBody provisionedDiskBody
			_ = json.Unmarshal(req.Body, &diskBody)
			target := diskLabelIAMTarget{"operator@example.invalid", req.Project, req.Zone, diskBody.Name}
			labelRaw := diskLabelFixture(t, target, "CAN_ACCESS", "GRANTED", "NOT_DENIED", "ALLOWED")
			if fault == "denied" {
				labelRaw = diskLabelFixture(t, target, "CANNOT_ACCESS", "NOT_GRANTED", "NOT_DENIED", "ALLOWED")
			}
			if fault == "unknown" {
				labelRaw = diskLabelFixture(t, target, "UNKNOWN_INFO", "UNKNOWN_INFO", "NOT_DENIED", "ALLOWED")
			}
			labelProgram := "printf '%s' '" + labelRaw + "'\n"
			if fault == "provider failure" {
				labelProgram = "printf 'SYNTHETIC_SECRET' >&2\nexit 1\n"
			}
			if fault == "drift" {
				labelProgram = "if [ -f \"$CLOUDSDK_CONFIG/label-once\" ]; then printf '%s' '" + diskLabelFixture(t, target, "UNKNOWN_INFO", "GRANTED", "NOT_DENIED", "UNKNOWN_INFO") + "'; else touch \"$CLOUDSDK_CONFIG/label-once\"; printf '%s' '" + labelRaw + "'; fi\n"
			}
			// The emulated baseline calls this fixture with the contextual probe
			// target for the label check and the project request otherwise.
			program = "#!/bin/sh\ncase \"$6\" in *'\"probe\":'*) \n" + labelProgram + ";;\n*)\n" + strings.TrimPrefix(program, "#!/bin/sh\n") + ";;\nesac\n"
			if err := os.WriteFile(python, []byte(program), 0700); err != nil {
				t.Fatal(err)
			}
			info, _ := json.Marshal(map[string]any{"basic": map[string]string{"python_location": python, "python_version": "3.13.5 (main)", "version": "560.0.0"}, "installation": map[string]string{"sdk_root": filepath.Dir(filepath.Dir(c.boundary.resolvedExecutable))}})
			scriptResponse(t, sdk, "info", string(info), 0)

			var expected []byte
			if fault == "boot" || fault == "data" {
				baseline, err := c.ObservePlannedDiskPermissions(ctx, plan, id, absence, source)
				if err != nil {
					t.Fatal("emulated baseline", err)
				}
				expected = baseline.JSON()
			}
			user, _ := json.Marshal(map[string]any{"email": target.Account, "verified_email": true})
			reader, _ := identityReaderFixture(t, string(user), identityProjectFixture, 200)
			base := reader.base
			projectCalls, labelCalls, diskCalls := 0, 0, 0
			reader.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host == "compute.googleapis.com" {
					diskCalls++
					q := req.URL.Query()
					if projectCalls != 2 || labelCalls != 2 || diskCalls > 2 || req.Method != http.MethodGet || req.URL.Path != "/compute/v1/projects/"+target.Project+"/aggregated/disks" || q.Get("fields") != googleDisksProjection || q.Get("includeAllScopes") != "true" || q.Get("maxResults") != "500" || q.Get("pageToken") != "" || q.Has("filter") || q.Has("returnPartialSuccess") {
						t.Fatal("wrong final absence request or ordering")
					}
					response := `{}`
					if fault == "appeared" {
						location := "https://www.googleapis.com/compute/v1/projects/" + target.Project + "/zones/" + target.Zone
						body, err := json.Marshal(map[string]any{"items": map[string]any{"zones/" + target.Zone: map[string]any{"disks": []map[string]string{{"name": target.Name, "zone": location, "selfLink": location + "/disks/" + target.Name}}}}})
						if err != nil {
							t.Fatal(err)
						}
						response = string(body)
					}
					return inheritedRoleHTTPResponse(req, response, 200), nil
				}
				if req.URL.Host != "policytroubleshooter.googleapis.com" {
					return base.RoundTrip(req)
				}
				var input struct {
					Tuple googleContextIAMTuple `json:"accessTuple"`
				}
				if json.NewDecoder(req.Body).Decode(&input) != nil {
					t.Fatal("request fixture")
				}
				var response string
				status := 200
				switch input.Tuple.Permission {
				case "compute.disks.create":
					projectCalls++
					if projectCalls > 2 || labelCalls != 0 {
						t.Fatal("invalid project query order")
					}
					var wire projectIAMDecision
					if json.Unmarshal([]byte(projectRaw), &wire) != nil {
						t.Fatal("fixture")
					}
					if fault == "boundary drift" && projectCalls == 2 {
						wire.Overall = "UNKNOWN_INFO"
						wire.Boundary = "PAB_ACCESS_STATE_UNKNOWN_INFO"
					}
					body, _ := json.Marshal(map[string]any{"accessTuple": wire.Tuple, "overallAccessState": wire.Overall,
						"allowPolicyExplanation": map[string]string{"allowAccessState": wire.Allow},
						"denyPolicyExplanation":  map[string]string{"denyAccessState": wire.Deny},
						"pabPolicyExplanation":   map[string]string{"principalAccessBoundaryAccessState": wire.Boundary}})
					response = string(body)
				case "compute.disks.setLabels":
					labelCalls++
					if projectCalls != 2 || labelCalls > 2 {
						t.Fatal("invalid label query order")
					}
					var wire diskLabelIAMWire
					if json.Unmarshal([]byte(labelRaw), &wire) != nil {
						t.Fatal("fixture")
					}
					if fault == "drift" && labelCalls == 2 {
						wire.Decision.Overall = "UNKNOWN_INFO"
						wire.Decision.Boundary = "PAB_ACCESS_STATE_UNKNOWN_INFO"
					}
					response = googleContextProvider(t, sdkIAMContextTarget{Probe: diskLabelIAMProbe(target)}, wire.Decision.Overall, wire.Decision.Allow, wire.Decision.Deny, wire.Decision.Boundary)
					if fault == "provider failure" {
						response = `{"error":{"message":"SYNTHETIC_SECRET"}}`
						status = 503
					}
				default:
					t.Fatal("unexpected permission query")
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(response)), Request: req}, nil
			})
			c.googleIdentity = reader
			before := len(commandLog(t, sdk))
			proof, err := c.ObservePlannedDiskPermissions(ctx, plan, id, absence, source)
			wantDiskCalls := 0
			switch fault {
			case "boot", "data":
				wantDiskCalls = 2
			case "appeared":
				wantDiskCalls = 1
			}
			if diskCalls != wantDiskCalls {
				t.Fatal("final absence skipped or dispatched after failed prerequisite", diskCalls, wantDiskCalls)
			}
			if fault == "boot" || fault == "data" {
				if err != nil || !proof.FreshFor(plan, id, fixedClock()) || !bytes.Equal(expected, proof.JSON()) || projectCalls != 2 || labelCalls != 2 {
					t.Fatal("valid permission proof refused", err)
				}
				if proof.FreshFor(plan, id, fixedClock().Add(30*time.Second)) || proof.FreshFor(provision.Plan{}, id, fixedClock()) || proof.FreshFor(plan, "foreign", fixedClock()) {
					t.Fatal("proof escaped scope")
				}
				var receipt struct{ ProjectCreation json.RawMessage }
				if err := json.Unmarshal(proof.JSON(), &receipt); err != nil || len(receipt.ProjectCreation) == 0 {
					t.Fatal("PAB evidence omitted", err)
				}
				weakened := proof
				weakened.creation = ProjectIAMObservation{}
				if weakened.FreshFor(plan, id, fixedClock()) {
					t.Fatal("proof without boundary evidence usable")
				}
				weakened = proof
				weakened.label = diskLabelIAMWire{}
				if weakened.FreshFor(plan, id, fixedClock()) {
					t.Fatal("proof without label boundary usable")
				}
				original := string(proof.JSON())
				proof.JSON()[0] = '!'
				if string(proof.JSON()) != original {
					t.Fatal("mutable proof")
				}
			} else if err == nil || len(proof.JSON()) != 0 {
				t.Fatal("unsafe permissions accepted")
			}
			if err != nil && strings.Contains(err.Error(), "SYNTHETIC_SECRET") {
				t.Fatal("provider output leaked")
			}
			calls := commandLog(t, sdk)[before:]
			if strings.HasPrefix(fault, "boundary ") {
				if labelCalls != 0 {
					t.Fatal("failed prerequisite dispatched label query")
				}
				for _, call := range calls {
					if strings.Contains(call, "policy-intelligence troubleshoot-policy") {
						t.Fatal("legacy check ran after failed boundary prerequisite")
					}
				}
			}
			if fault == "missing source" || fault == "missing absence" || fault == "wrong disk absence" || fault == "expired" || fault == "canceled" {
				if len(calls) != 0 || projectCalls != 0 || labelCalls != 0 {
					t.Fatal("invalid prerequisite dispatched")
				}
			}
			for _, call := range calls {
				if strings.Contains(call, "policy-intelligence troubleshoot-policy") {
					t.Fatal("legacy allow/deny-only transport used")
				}
			}

		})
	}
}

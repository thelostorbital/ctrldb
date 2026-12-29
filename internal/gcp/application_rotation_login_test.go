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

	"github.com/thelostorbital/ctrldb/internal/control"
)

func TestApplicationRotationLoginRequiresOriginalVMAndAllFreshPermissions(t *testing.T) {
	history, a, now := originalRotationAccessFixture(t)
	original := growthLoginVMFixture(t, history.application.source)
	for _, fault := range []string{"none", "identity before", "identity after", "instance error", "replacement", "service account", "metadata", "denied login", "denied serial", "denied actAs", "unknown", "principal", "resource", "duplicate", "unknown field", "permission drift", "permission error", "expiry", "clock reversal", "cancel before", "cancel during", "source changed", "review changed", "foreign approval", "evidence expiry"} {
		t.Run(fault, func(t *testing.T) {
			b := *history.application.source
			h := *history
			application := *history.application
			h.application = &application
			h.application.source = &b
			at := now
			approval := a
			if fault == "foreign approval" {
				approval = control.DeploymentApproval{}
			}
			if fault == "review changed" {
				h.review.OperationID = "op-ffffffffffffffff"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "cancel before" {
				cancel()
			}
			identities, instances, permissions := 0, 0, 0
			got, err := observeApplicationRotationLogin(ctx, &h, approval, func() time.Time { return at }, time.Minute, growthLoginReads{
				identity: func(context.Context) (string, error) {
					identities++
					if fault == "identity before" || fault == "identity after" && identities == 2 {
						return "999", nil
					}
					return b.number, nil
				},
				instance: func(context.Context) ([]byte, error) {
					instances++
					if fault == "instance error" {
						return nil, errors.New("synthetic")
					}
					raw := original
					if instances == 2 {
						switch fault {
						case "replacement":
							raw = []byte(strings.Replace(string(raw), `"id":"1001"`, `"id":"9999"`, 1))
						case "service account":
							raw = []byte(strings.Replace(string(raw), b.inputs.ServiceAccount, "foreign-sa@"+b.inputs.Project+".iam.gserviceaccount.com", 1))
						case "metadata":
							raw = []byte(strings.Replace(string(raw), "enable-oslogin", "foreign-oslogin", 1))
						}
					}
					return raw, nil
				},
				permission: func(_ context.Context, target sdkIAMContextTarget) ([]byte, error) {
					permissions++
					index := (permissions - 1) % 3
					wants := []string{"compute.instances.osAdminLogin", "compute.instances.getSerialPortOutput", "iam.serviceAccounts.actAs"}
					vm := "projects/" + b.inputs.Project + "/zones/" + b.host.Zone + "/instances/" + b.host.Instance.ID
					sa := "projects/" + b.inputs.Project + "/serviceAccounts/" + b.inputs.ServiceAccount
					resource := vm
					if index == 2 {
						resource = sa
					}
					if target.Probe.StepID != "application-rotation-login" || target.Probe.Permission != wants[index] || target.Probe.ResourceName != resource || target.Probe.Principal != b.inputs.Account || target.ProjectNumber != b.number {
						t.Fatal("unbound login permission")
					}
					raw := []byte(backupContextFixture(t, target, backupAccessWire("CAN_ACCESS", "GRANTED", "NOT_DENIED")))
					if permissions > 3 {
						switch fault {
						case "denied login", "denied serial", "denied actAs":
							if (fault == "denied login" && index == 0) || (fault == "denied serial" && index == 1) || (fault == "denied actAs" && index == 2) {
								raw = []byte(backupContextFixture(t, target, backupAccessWire("CANNOT_ACCESS", "GRANTED", "DENIED")))
							}
						case "unknown":
							raw = []byte(strings.ReplaceAll(string(raw), "DENY_ACCESS_STATE_NOT_DENIED", "DENY_ACCESS_STATE_UNKNOWN_INFO"))
						case "principal":
							raw = []byte(strings.ReplaceAll(string(raw), b.inputs.Account, "foreign@example.invalid"))
						case "resource":
							raw = []byte(strings.ReplaceAll(string(raw), resource, "projects/foreign-project"))
						case "duplicate":
							raw = append([]byte(`{"decision":{},`), raw[1:]...)
						case "unknown field":
							raw = append([]byte(`{"extra":true,`), raw[1:]...)
						case "permission drift":
							raw = []byte(strings.ReplaceAll(string(raw), "PAB_ACCESS_STATE_NOT_ENFORCED", "PAB_ACCESS_STATE_ALLOWED"))
						case "permission error":
							return nil, errors.New("synthetic")
						case "expiry":
							at = a.ValidUntil()
						case "evidence expiry":
							at = now.Add(time.Minute)
						case "clock reversal":
							at = now.Add(-time.Second)
						case "cancel during":
							cancel()
						case "source changed":
							h.sourceSHA = ""
						}
					}
					return raw, nil
				},
			})
			if fault == "foreign approval" || fault == "review changed" || fault == "cancel before" {
				if identities != 0 || instances != 0 || permissions != 0 {
					t.Fatal("unapproved input reached provider reads")
				}
			}
			if fault != "none" {
				if err == nil || len(got.JSON()) != 0 {
					t.Fatal("unsafe login admission accepted", fault)
				}
				return
			}
			if err != nil || identities != 2 || instances != 2 || permissions != 6 || !got.matches(&h, a, at) || got.validUntil.After(now.Add(time.Minute)) || got.validUntil.After(a.ValidUntil()) || got.validUntil.After(h.review.ValidUntil) {
				t.Fatal("complete login admission", err, identities, instances, permissions)
			}
			if got.matches(&h, a, got.validUntil) || got.matches(&h, a, at.Add(-time.Second)) || got.matches(&h, control.DeploymentApproval{}, at) {
				t.Fatal("receipt escaped bounds")
			}
			raw := got.JSON()
			raw[0] = '!'
			if !json.Valid(got.JSON()) {
				t.Fatal("receipt alias")
			}
		})
	}
}

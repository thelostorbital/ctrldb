// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/compute/apiv1/computepb"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestGoogleSubmittedInstanceReadback(t *testing.T) {
	original, originalRequest, originalVM, originalOperation, observedAt := instanceReadbackFixture(t)
	var legacy instanceInsertionObservation
	for _, native := range []bool{false, true} {
		for _, fault := range []string{"none", "replacement", "unknown", "duplicate", "external IPv6", "denied", "operation drift", "wrong request", "canceled", "operation first denied", "operation denied", "operation malformed", "operation canceled", "operation expired"} {
			if !native && (fault == "operation canceled" || fault == "operation expired") {
				continue
			}
			t.Run(map[bool]string{false: "legacy", true: "google"}[native]+"/"+fault, func(t *testing.T) {
				s, request, now := original, originalRequest, observedAt
				s.response, s.target.Body = bytes.Clone(original.response), bytes.Clone(original.target.Body)
				request.Body = bytes.Clone(originalRequest.Body)
				vm, op := bytes.Clone(originalVM), bytes.Clone(originalOperation)
				c, sdk := testReadClient(t, "valid", 30*time.Second)
				if err := os.Mkdir(filepath.Join(sdk, "responses"), 0700); err != nil {
					t.Fatal(err)
				}
				c.clock = func() time.Time { return now }
				c.reuseIdentities()
				changed := string(vm)
				switch fault {
				case "replacement":
					changed = strings.Replace(changed, `"id":"4001"`, `"id":"4002"`, 1)
				case "unknown":
					changed = strings.TrimSuffix(changed, "}") + `,"unexpected":true}`
				case "duplicate":
					changed = strings.TrimSuffix(changed, "}") + `,"id":"4001"}`
				case "external IPv6":
					changed = strings.Replace(changed, `"networkInterfaces":[{`, `"networkInterfaces":[{"ipv6AccessConfigs":[{"externalIpv6":"2001:db8::1"}],`, 1)
				}
				if (fault == "replacement" || fault == "external IPv6") && changed == string(vm) {
					t.Fatal("fixture did not change")
				}
				scriptResponseSequence(t, sdk, "compute_instances_describe_"+s.instanceID, string(vm), changed)
				if !native && fault == "denied" {
					scriptResponse(t, sdk, "compute_instances_describe_"+s.instanceID+".2", "sensitive detail", 23)
				}
				secondOp := string(op)
				if fault == "operation drift" {
					secondOp = strings.Replace(secondOp, `"id":"3001"`, `"id":"3002"`, 1)
				}
				if fault == "operation malformed" {
					secondOp = `{`
				}
				scriptResponseSequence(t, sdk, "compute_operations_describe_"+s.operationName, string(op), secondOp)
				if !native && fault == "operation denied" {
					scriptResponse(t, sdk, "compute_operations_describe_"+s.operationName+".2", "sensitive detail", 23)
				}
				if !native && fault == "operation first denied" {
					scriptResponse(t, sdk, "compute_operations_describe_"+s.operationName+".1", "sensitive detail", 23)
				}
				r, _ := identityReaderFixture(t, strings.ReplaceAll(identityUserFixture, "operator@example.com", s.target.Account), identityProjectFixture, 200)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				calls, operations, base := 0, 0, r.base
				r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.Host != "compute.googleapis.com" {
						return base.RoundTrip(req)
					}
					if strings.Contains(req.URL.Path, "/operations/") {
						operations++
						if req.Method != "GET" || req.URL.Path != "/compute/v1/projects/"+s.target.Project+"/zones/"+s.target.Zone+"/operations/"+s.operationName || req.URL.Query().Get("fields") != instanceOperationProjection || len(req.URL.Query()) != 1 || operations != calls || operations > 2 {
							t.Fatal("operation scope/order/retry")
						}
						raw, status := string(op), 200
						if operations == 2 {
							raw = secondOp
							switch fault {
							case "operation denied":
								status = 403
							case "operation canceled":
								cancel()
							case "operation expired":
								now = now.Add(time.Hour)
							}
						}
						if fault == "operation first denied" {
							status = 403
						}
						if status != 200 {
							raw = `{"error":{"message":"sensitive detail"}}`
						}
						return inheritedRoleHTTPResponse(req, raw, status), nil
					}
					calls++
					if operations != calls-1 || calls > 2 || req.Method != "GET" || req.URL.Path != "/compute/v1/projects/"+s.target.Project+"/zones/"+s.target.Zone+"/instances/"+s.instanceID || req.URL.Query().Get("fields") != googleInstanceReadbackFields || len(req.URL.Query()) != 1 || req.Header.Get("X-Goog-User-Project") != s.target.Project {
						t.Fatal("instance request scope/order")
					}
					raw, status := string(vm), 200
					if calls == 2 {
						raw = changed
						if fault == "denied" {
							raw, status = `{"error":{"message":"sensitive detail"}}`, 403
						}
					}
					return inheritedRoleHTTPResponse(req, raw, status), nil
				})
				if native {
					c.googleIdentity = r
				}
				if fault == "wrong request" {
					request.Project = "foreign-project"
				}
				if fault == "canceled" {
					cancel()
				}
				before := len(commandLog(t, sdk))
				got, err := c.observeSubmittedInstance(ctx, s, request)
				if fault == "none" {
					if err != nil || !got.matches(s, now) {
						t.Fatal("original instance proof", err)
					}
					if native && !reflect.DeepEqual(got, legacy) {
						t.Fatal("canonical instance evidence changed")
					}
					legacy = got
				} else if err == nil || !got.observedAt.IsZero() || strings.Contains(err.Error(), "sensitive") {
					t.Fatal("unsafe instance proof", err)
				}
				want := 2
				if fault == "wrong request" || fault == "canceled" {
					want = 0
					if len(commandLog(t, sdk)) != before {
						t.Fatal("invalid admission dispatched")
					}
				} else if fault != "operation first denied" && !bytes.Equal(got.operation, legacy.operation) {
					t.Fatal("original operation evidence lost")
				}
				if fault == "operation first denied" {
					want = 1
					if len(got.operation) != 0 {
						t.Fatal("invented operation evidence")
					}
				}
				if native && calls != want {
					t.Fatal("native dispatch or retry", calls, want)
				}
				if native {
					wantOps := 1
					if fault == "none" || strings.HasPrefix(fault, "operation ") {
						wantOps = 2
					}
					if fault == "operation first denied" {
						wantOps = 1
					}
					if fault == "wrong request" || fault == "canceled" {
						wantOps = 0
					}
					if operations != wantOps {
						t.Fatal("operation freshness/order", operations, wantOps)
					}
					for _, cmd := range commandLog(t, sdk)[before:] {
						if strings.Contains(cmd, "compute instances describe") || strings.Contains(cmd, "compute operations describe") {
							t.Fatal("legacy fallback")
						}
					}
				}
			})
		}
	}
}

func TestGoogleOriginalInstanceFailuresAndAdmission(t *testing.T) {
	for _, fault := range []string{"403", "404", "429", "503", "oversized", "identity", "project number", "name selector", "zone", "deadline", "canceled"} {
		t.Run(fault, func(t *testing.T) {
			user := identityUserFixture
			if fault == "identity" {
				user = strings.ReplaceAll(user, "operator@", "foreign@")
			}
			r, _ := identityReaderFixture(t, user, identityProjectFixture, 200)
			calls, base := 0, r.base
			r.base = identityRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.Host != "compute.googleapis.com" {
					return base.RoundTrip(req)
				}
				calls++
				if fault == "deadline" {
					<-req.Context().Done()
					return nil, req.Context().Err()
				}
				code := map[string]int{"403": 403, "404": 404, "429": 429, "503": 503}[fault]
				body := `{"error":{"message":"sensitive detail"}}`
				if fault == "oversized" {
					code, body = 200, strings.Repeat(" ", int(readStdoutLimit)+1)
				}
				return inheritedRoleHTTPResponse(req, body, code), nil
			})
			c := &ReadClient{googleIdentity: r, commandTimeout: 100 * time.Millisecond, clock: fixedClock}
			common := commandContext{account: "operator@example.com", project: "example-project", projectNumber: "123456789"}
			id, zone := "2001", "us-central1-a"
			if fault == "project number" {
				common.projectNumber = "987654321"
			}
			if fault == "name selector" {
				id = "example-instance"
			}
			if fault == "zone" {
				zone = "../other"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if fault == "canceled" {
				cancel()
			}
			raw, err := c.readOriginalInstance(ctx, common, zone, id)
			want := 1
			if fault == "identity" || fault == "project number" || fault == "name selector" || fault == "zone" || fault == "canceled" {
				want = 0
			}
			if err == nil || len(raw) != 0 || calls != want || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe/retried instance observation", err, calls)
			}
		})
	}
}

func TestGoogleOriginalInstanceCapability(t *testing.T) {
	target := googleOriginalInstanceTarget{googleIdentityTarget{"operator@example.com", "example-project", "123456789"}, "us-central1-a", "2001"}
	for _, fault := range []string{"host", "project", "zone", "name", "query", "conditional", "method", "body", "scheme", "fragment", "user", "host override"} {
		t.Run(fault, func(t *testing.T) {
			req, _ := http.NewRequest("GET", "https://compute.googleapis.com"+target.path(), nil)
			switch fault {
			case "host":
				req.URL.Host = "other.invalid"
			case "project":
				req.URL.Path = strings.Replace(req.URL.Path, "example-project", "foreign-project", 1)
			case "zone":
				req.URL.Path = strings.Replace(req.URL.Path, "us-central1-a", "us-east1-b", 1)
			case "name":
				req.URL.Path = strings.Replace(req.URL.Path, "2001", "example-instance", 1)
			case "query":
				req.URL.RawQuery = "fields=name"
			case "conditional":
				req.Header.Set("If-None-Match", "etag")
			case "method":
				req.Method = "DELETE"
			case "body":
				req.Body = io.NopCloser(strings.NewReader("{}"))
			case "scheme":
				req.URL.Scheme = "http"
			case "fragment":
				req.URL.Fragment = "extra"
			case "user":
				req.URL, _ = req.URL.Parse("https://other@compute.googleapis.com" + target.path())
			case "host override":
				req.Host = "other.invalid"
			}
			transport := &googleOriginalInstanceHTTP{target: target, base: identityRoundTripFunc(func(*http.Request) (*http.Response, error) { t.Fatal("unsafe capability dispatched"); return nil, nil })}
			if _, err := transport.RoundTrip(req); err == nil {
				t.Fatal("unsafe capability accepted")
			}
		})
	}
}

// Independently expand the API mask and compare it with the established SDK
// projection, then resolve every selected path against the pinned v1 schema.
func TestGoogleInstanceReadbackProjectionCoverage(t *testing.T) {
	selected := map[string]bool{}
	mask := googleInstanceReadbackFields
	var parse func(string)
	parse = func(prefix string) {
		for len(mask) > 0 {
			end := strings.IndexAny(mask, ",()")
			if end < 0 {
				end = len(mask)
			}
			if end == 0 {
				t.Fatal("empty field selector")
			}
			name := prefix + mask[:end]
			mask = mask[end:]
			if len(mask) > 0 && mask[0] == '(' {
				mask = mask[1:]
				parse(name + ".")
			} else {
				if selected[name] {
					t.Fatal("duplicate field")
				}
				selected[name] = true
			}
			if len(mask) == 0 {
				return
			}
			switch mask[0] {
			case ',':
				mask = mask[1:]
			case ')':
				mask = mask[1:]
				return
			default:
				t.Fatal("invalid mask")
			}
		}
	}
	parse("")
	expected := map[string]bool{}
	for _, path := range strings.Split(instanceReadbackProjection, ",") {
		expected[strings.ReplaceAll(path, "[]", "")] = true
	}
	delete(expected, "networkInterfaces.externalIpv6")
	if !reflect.DeepEqual(selected, expected) {
		t.Fatal("API field selection differs from legacy projection")
	}
	for path := range selected {
		descriptor := (&computepb.Instance{}).ProtoReflect().Descriptor()
		parts := strings.Split(path, ".")
		for i, part := range parts {
			var field protoreflect.FieldDescriptor
			for j := 0; j < descriptor.Fields().Len(); j++ {
				candidate := descriptor.Fields().Get(j)
				if candidate.JSONName() == part {
					field = candidate
					break
				}
			}
			if field == nil {
				t.Fatal("field absent from v1 schema", path)
			}
			if i < len(parts)-1 {
				descriptor = field.Message()
				if descriptor == nil {
					t.Fatal("non-object field parent", path)
				}
			}
		}
	}
}

// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package hostoperation

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostlock"
)

const guestToken = "synthetic-test-token-not-a-credential"

func guestControlTarget() ControlReadTarget {
	return ControlReadTarget{Control: hostlock.Target{Project: "example-project", ProjectNumber: "123456789", Environment: "example-env", Bucket: "example-control", BucketGeneration: "12345", BucketCreatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}, InstanceID: "98765", Instance: "example-vm", Zone: "us-central1-a", ServiceAccount: "example-host@example-project.iam.gserviceaccount.com"}
}

func guestMetadataValues(target ControlReadTarget) map[string]string {
	base := "/computeMetadata/v1/"
	account := base + "instance/service-accounts/" + target.ServiceAccount
	return map[string]string{
		base + "instance/id": target.InstanceID, base + "instance/name": target.Instance,
		base + "project/project-id": target.Control.Project, base + "project/numeric-project-id": target.Control.ProjectNumber,
		base + "instance/service-accounts/default/email": target.ServiceAccount,
		base + "instance/zone":                           "projects/" + target.Control.ProjectNumber + "/zones/" + target.Zone,
		base + "instance/network-interfaces/0/ip":        "10.20.0.2",
		base + "instance/hostname":                       target.Instance + ".us-central1-a.c.example-project.internal",
		account + "/email":                               target.ServiceAccount,
		account + "/scopes":                              "https://www.googleapis.com/auth/cloud-platform\n",
		account + "/token":                               `{"access_token":"` + guestToken + `","expires_in":300,"token_type":"Bearer"}`,
	}
}

type guestProvider struct {
	t                  *testing.T
	fault, created     string
	buckets, objects   int
	metadata, requests []string
}

func (p *guestProvider) clients(target ControlReadTarget) (*http.Client, *http.Client) {
	metadata := metadataClient()
	metadata.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Host != "169.254.169.254" || r.Header.Get("Authorization") != "" || r.Header.Get("Metadata-Flavor") != "Google" {
			p.t.Fatal("unsafe metadata request")
		}
		path := strings.TrimPrefix(r.URL.Path, "/computeMetadata/v1/")
		p.metadata = append(p.metadata, path)
		value, ok := guestMetadataValues(target)[r.URL.Path]
		if !ok {
			p.t.Fatal("unexpected metadata path", path)
		}
		if p.fault == path {
			value = "wrong"
		}
		header := http.Header{"Metadata-Flavor": {"Google"}}
		if p.fault == "metadata-header" {
			header = http.Header{}
		}
		return &http.Response{StatusCode: 200, Header: header, Body: io.NopCloser(strings.NewReader(value))}, nil
	})
	api := escrowAPIClient()
	api.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Scheme != "https" || r.URL.Host != "storage.googleapis.com" || r.Body != nil || r.Header.Get("Authorization") != "Bearer "+guestToken {
			p.t.Fatal("unsafe storage request")
		}
		p.requests = append(p.requests, r.URL.Path)
		var value map[string]any
		switch r.URL.Path {
		case "/storage/v1/b/example-control":
			p.buckets++
			if r.URL.Query().Get("fields") != automationBucketFields {
				p.t.Fatal("unbound bucket projection")
			}
			value = map[string]any{"name": "example-control", "projectNumber": "123456789", "generation": "12345", "timeCreated": p.created}
			if p.fault == "bucket-replaced" && p.buckets == 2 {
				value["generation"] = "54321"
			}
			if p.fault == "bucket-time-replaced" && p.buckets == 2 {
				value["timeCreated"] = "2026-01-01T00:00:00.000000001Z"
			}
			if p.fault == "wrong-project" {
				value["projectNumber"] = "333"
			}
		case "/storage/v1/b/example-control/o/locks/example-env.json":
			p.objects++
			if r.URL.Query().Get("fields") != automationLockFields || !strings.Contains(r.URL.EscapedPath(), "locks%2Fexample-env.json") {
				p.t.Fatal("unbound object projection")
			}
			value = map[string]any{"bucket": "example-control", "name": "locks/example-env.json", "generation": "777", "metageneration": "1", "size": "1320", "crc32c": "AAAAAA==", "timeCreated": "2026-02-01T00:00:00Z"}
			switch p.fault {
			case "wrong-object":
				value["name"] = "locks/other.json"
			case "object-generation":
				value["generation"] = "0"
			case "large-lock":
				value["size"] = "16385"
			case "unknown":
				value["unexpected"] = true
			}
		default:
			p.t.Fatal("unexpected storage request", r.URL.Path)
		}
		raw, _ := json.Marshal(value)
		status := http.StatusOK
		switch {
		case p.fault == "denied" && p.objects == 1:
			status, raw = http.StatusForbidden, []byte(`{"error":"`+guestToken+`"}`)
		case p.fault == "duplicate" && p.objects == 1:
			raw = append([]byte(`{"bucket":"wrong",`), raw[1:]...)
		case p.fault == "oversized" && p.objects == 1:
			raw = []byte(strings.Repeat("x", (16<<10)+1))
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})
	return metadata, api
}

func TestControlReadChecksExactHostAndBracketsObjectWithBucket(t *testing.T) {
	p := &guestProvider{t: t, created: "2026-01-01T00:00:00Z"}
	target := guestControlTarget()
	metadata, api := p.clients(target)
	if err := checkControlRead(context.Background(), target, metadata, api); err != nil {
		t.Fatal(err)
	}
	if p.buckets != 2 || p.objects != 1 || len(p.requests) != 3 || p.requests[1] != "/storage/v1/b/example-control/o/locks/example-env.json" {
		t.Fatal("object read was not bracketed by bucket identity", p.requests)
	}
	for _, want := range []string{"instance/id", "instance/name", "project/project-id", "project/numeric-project-id", "instance/service-accounts/default/email", "instance/zone"} {
		found := false
		for _, got := range p.metadata {
			found = found || got == want
		}
		if !found {
			t.Fatal("VM identity key not checked", want)
		}
	}
}

// Go RFC3339Nano trims trailing zeros; the provider may not. Distinct bucket
// creation times must still never compare equal.
func TestControlReadComparesBucketCreationAtNanosecondPrecision(t *testing.T) {
	target := guestControlTarget()
	target.Control.BucketCreatedAt = time.Date(2026, 1, 1, 0, 0, 0, 310000000, time.UTC)
	for _, created := range []string{"2026-01-01T00:00:00.31Z", "2026-01-01T00:00:00.310Z", "2026-01-01T00:00:00.310000000Z"} {
		p := &guestProvider{t: t, created: created}
		metadata, api := p.clients(target)
		if err := checkControlRead(context.Background(), target, metadata, api); err != nil || p.buckets != 2 {
			t.Fatal("equivalent creation time refused", created, err)
		}
	}
	p := &guestProvider{t: t, created: "2026-01-01T00:00:00.310000001Z"}
	metadata, api := p.clients(target)
	if err := checkControlRead(context.Background(), target, metadata, api); err == nil || p.buckets != 1 || p.objects != 0 {
		t.Fatal("replaced bucket admitted or object read before bucket identity")
	}
}

func TestControlReadRefusesEveryUncertainRead(t *testing.T) {
	faults := []string{"instance/id", "instance/name", "project/project-id", "project/numeric-project-id", "instance/zone",
		"instance/service-accounts/default/email", "instance/service-accounts/example-host@example-project.iam.gserviceaccount.com/token", "metadata-header",
		"denied", "wrong-object", "object-generation", "large-lock", "unknown", "duplicate", "oversized",
		"bucket-replaced", "bucket-time-replaced", "wrong-project"}
	for _, fault := range faults {
		t.Run(fault, func(t *testing.T) {
			p := &guestProvider{t: t, fault: fault, created: "2026-01-01T00:00:00Z"}
			target := guestControlTarget()
			metadata, api := p.clients(target)
			err := checkControlRead(context.Background(), target, metadata, api)
			if err == nil {
				t.Fatal("uncertain control-object read accepted")
			}
			if strings.Contains(err.Error(), guestToken) || err.Error() != errControlRead.Error() {
				t.Fatal("control read failure exposed provider diagnostics")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &guestProvider{t: t, created: "2026-01-01T00:00:00Z"}
	metadata, api := p.clients(guestControlTarget())
	if checkControlRead(ctx, guestControlTarget(), metadata, api) == nil || len(p.metadata) != 0 {
		t.Fatal("canceled control read reached metadata")
	}
}

func TestControlReadTargetEncodingIsCanonicalAndValidated(t *testing.T) {
	target := guestControlTarget()
	encoded, err := EncodeControlReadTarget(target)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(encoded, " ;&|'\"$`\\\n") {
		t.Fatal("encoded target contains shell metacharacters")
	}
	parsed, err := ParseControlReadTarget(encoded)
	if err != nil || parsed != target {
		t.Fatal("canonical target refused", err)
	}
	raw, _ := json.Marshal(target)
	for name, candidate := range map[string]string{
		"unpadded":  strings.TrimRight(base64.StdEncoding.EncodeToString(raw), "="),
		"duplicate": base64.StdEncoding.EncodeToString(append([]byte(`{"instanceId":"1",`), raw[1:]...)),
		"unknown":   base64.StdEncoding.EncodeToString(append([]byte(`{"extra":1,`), raw[1:]...)),
		"trailing":  base64.StdEncoding.EncodeToString(append(raw, []byte(" {}")...)),
		"empty":     "",
		"oversized": strings.Repeat("A", 4100),
	} {
		if _, err := ParseControlReadTarget(candidate); err == nil {
			t.Fatal("noncanonical target accepted", name)
		}
	}
	for _, change := range []func(*ControlReadTarget){
		func(v *ControlReadTarget) { v.Control.Bucket = "other;id" },
		func(v *ControlReadTarget) { v.Control.ProjectNumber = "0" },
		func(v *ControlReadTarget) { v.InstanceID = "098765" },
		func(v *ControlReadTarget) { v.Instance = "vm;id" },
		func(v *ControlReadTarget) { v.Zone = "us-central1-a;id" },
		func(v *ControlReadTarget) { v.ServiceAccount = "operator@example.invalid" },
		func(v *ControlReadTarget) { v.ServiceAccount = "example-host@other-project.iam.gserviceaccount.com" },
	} {
		changed := guestControlTarget()
		change(&changed)
		if changed.Valid() {
			t.Fatal("invalid target accepted")
		}
		if _, err := EncodeControlReadTarget(changed); err == nil {
			t.Fatal("invalid target encoded")
		}
	}
	single := guestControlTarget()
	single.Instance = "a"
	if !single.Valid() {
		t.Fatal("valid single character VM name refused")
	}
}

func TestGuestIdentityReadsFixedBoundedMetadata(t *testing.T) {
	target := guestControlTarget()
	for _, fault := range []string{"none", "metadata-header", "control", "oversized"} {
		t.Run(fault, func(t *testing.T) {
			p := &guestProvider{t: t, fault: fault}
			metadata, _ := p.clients(target)
			if fault == "control" || fault == "oversized" {
				inner := metadata.Transport
				metadata.Transport = escrowTransport(func(r *http.Request) (*http.Response, error) {
					response, err := inner.RoundTrip(r)
					if err == nil && strings.HasSuffix(r.URL.Path, "/instance/hostname") {
						body := "bad\nhost"
						if fault == "oversized" {
							body = strings.Repeat("x", 1025)
						}
						response.Body = io.NopCloser(strings.NewReader(body))
					}
					return response, err
				})
			}
			got, err := observeGuestIdentity(context.Background(), metadata)
			if fault != "none" {
				if err == nil || got != (GuestIdentity{}) {
					t.Fatal("uncertain identity accepted")
				}
				return
			}
			want := GuestIdentity{"HostGuestIdentityV1", "example-project", "projects/123456789/zones/us-central1-a", "98765", "example-vm", "10.20.0.2", "example-vm.us-central1-a.c.example-project.internal"}
			if err != nil || got != want {
				t.Fatal("identity differs", got, err)
			}
			keys := []string{"project/project-id", "instance/zone", "instance/id", "instance/name", "instance/network-interfaces/0/ip", "instance/hostname"}
			if strings.Join(p.metadata, ",") != strings.Join(keys, ",") {
				t.Fatal("identity query scope changed", p.metadata)
			}
			encoded, _ := json.Marshal(got)
			if !strings.HasPrefix(string(encoded), `{"schema":"HostGuestIdentityV1","project":`) {
				t.Fatal("identity wire format changed")
			}
		})
	}
}

func TestGuestScopeBindsProjectZoneAndInstance(t *testing.T) {
	target := guestControlTarget()
	for _, fault := range []string{"none", "project/project-id", "instance/id", "instance/zone", "metadata-header", "foreign-zone", "bad-input"} {
		t.Run(fault, func(t *testing.T) {
			p := &guestProvider{t: t, fault: fault}
			metadata, _ := p.clients(target)
			zone, id := target.Zone, target.InstanceID
			switch fault {
			case "foreign-zone":
				zone = "us-central1-b"
			case "bad-input":
				id = "0"
			}
			err := verifyGuestScope(context.Background(), metadata, target.Control.Project, zone, id)
			if (fault == "none") != (err == nil) {
				t.Fatal("guest scope decision wrong", err)
			}
			if fault == "bad-input" && len(p.metadata) != 0 {
				t.Fatal("invalid scope reached metadata")
			}
		})
	}
}

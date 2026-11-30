// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package gcp

import (
	"net/http"
	"strings"
	"testing"
)

// growthCompositeGoogle is the production ADC boundary of a growth-family
// composite (disk growth, host inspection and the maintenance flows that share
// the growth storage fixture). Two in-process fakes answer the official Go
// clients over one synthetic provider:
//
//   - the composite Google fake answers the requests whose answer lives in
//     the shared provider state file: contextual IAM decisions (the scenario's
//     GrowthIAM rows and the deletion guard's denials) and the retained
//     project deletion guard itself;
//   - the gcloud emulation answers every other request from the fixture's
//     scripted provider replies and state programs.
//
// Each fake fails the test for a request it does not model; neither falls
// back to the other.
type growthCompositeGoogle struct {
	state    *compositeGoogleFake
	scripted *gcloudEmulation
}

func (g *growthCompositeGoogle) RoundTrip(r *http.Request) (*http.Response, error) {
	if g.stateRequest(r) {
		return g.state.RoundTrip(r)
	}
	return g.scripted.RoundTrip(r)
}

func (g *growthCompositeGoogle) stateRequest(r *http.Request) bool {
	switch {
	case r.URL.Host == "policytroubleshooter.googleapis.com":
		return true
	case r.URL.Host == "iam.googleapis.com" && r.Method == http.MethodGet && g.state.guardID != "" && strings.HasSuffix(r.URL.Path, "/denypolicies/"+g.state.guardID):
		return true
	}
	return false
}

// attachGrowthCompositeGoogle replaces a growth fixture client's provider
// with growthCompositeGoogle. The client must already use the gcloud
// emulation (testReadClient) and path must hold the storage-factory state.
func attachGrowthCompositeGoogle(t *testing.T, c *ReadClient, path, account, project string) {
	t.Helper()
	if c.googleIdentity == nil {
		t.Fatal("growth composite without ADC boundary")
	}
	scripted, ok := c.googleIdentity.base.(*gcloudEmulation)
	if !ok {
		t.Fatal("growth composite without gcloud emulation")
	}
	state := attachCompositeGoogle(t, c, path, account, project)
	c.googleIdentity.base = &growthCompositeGoogle{state: state, scripted: scripted}
}

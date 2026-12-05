// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"testing"

	"github.com/thelostorbital/ctrldb/internal/gcp"
)

type untrustedActivityObserver struct {
	*fakeObserver
	failure error
}

func (observer untrustedActivityObserver) ObserveBootstrapActivity(context.Context, gcp.HarnessReadRequest) (gcp.BootstrapProviderActivity, error) {
	return gcp.BootstrapProviderActivity{Project: fixtureProject, Account: fixtureAccount, Quiescent: true}, observer.failure
}

func TestActivityCannotTurnUnsealedOrFailedEvidenceIntoSuccess(t *testing.T) {
	for _, provider := range []HarnessObserver{
		&fakeObserver{t: t},
		untrustedActivityObserver{fakeObserver: &fakeObserver{t: t}},
		untrustedActivityObserver{fakeObserver: &fakeObserver{t: t}, failure: errors.New("synthetic denied read")},
	} {
		result := runCLI(t, Providers{Observer: provider}, fixedNow, "test-harness", "activity", "--manifest", "testdata/manifest-disposable.json", "--account", fixtureAccount, "--json")
		if result.code != ExitPreconditionFailed || result.stdout != "" {
			t.Fatalf("untrusted activity published: %+v", result)
		}
	}
}

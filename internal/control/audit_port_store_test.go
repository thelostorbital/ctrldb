// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"errors"
	"testing"
)

type auditListPortFixture struct{ names []string }

func (*auditListPortFixture) UploadCreateOnly(context.Context, BucketIdentity, AuditObjectName, []byte) (ObjectDescriptor, error) {
	return ObjectDescriptor{}, errors.New("unused")
}

func (*auditListPortFixture) ReadObject(context.Context, BucketIdentity, AuditObjectName) ([]byte, ObjectDescriptor, bool, error) {
	return nil, ObjectDescriptor{}, false, errors.New("unused")
}

func (port *auditListPortFixture) ListAuditPrefix(context.Context, BucketIdentity, TypedAuditPrefix) ([]string, error) {
	return append([]string(nil), port.names...), nil
}

func TestPortAuditEvidenceStoreRejectsDuplicateAndOutOfPrefixProviderNames(t *testing.T) {
	t.Parallel()
	prefix, err := BootstrapClaimsPrefix("disposable-test", fixtureOperationID)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := BootstrapClaimObjectName("disposable-test", fixtureOperationID, "k1a-audit-handoff", 1)
	second, _ := BootstrapClaimObjectName("disposable-test", fixtureOperationID, "k2-control-bucket", 1)
	port := &auditListPortFixture{names: []string{first.String(), second.String()}}
	store := NewPortAuditEvidenceStore(port, BucketIdentity{Name: "audit", Project: fixtureProject, Location: fixtureRegion})
	listed, err := store.List(context.Background(), prefix)
	if err != nil || len(listed) != 2 || listed[0] != first || listed[1] != second {
		t.Fatalf("List() = %v, %v", listed, err)
	}
	for name, values := range map[string][]string{
		"duplicate": {first.String(), first.String()},
		"outside":   {"operations/other/op-0123456789abcdef/claims/k1a-audit-handoff-0000000001.json"},
		"malformed": {prefix.String() + "../escape.json"},
	} {
		t.Run(name, func(t *testing.T) {
			port.names = values
			if _, err := store.List(context.Background(), prefix); !errors.Is(err, ErrInvalidStoreRequest) {
				t.Fatalf("List() error = %v", err)
			}
		})
	}
}

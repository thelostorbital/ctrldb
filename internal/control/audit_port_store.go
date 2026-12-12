// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0

package control

import (
	"context"
	"fmt"
	"strings"
	"unicode"
)

// AuditStoragePort is the closed provider surface used by the append-only
// audit store. Listing takes a TypedAuditPrefix, so callers cannot supply raw
// pagination, delimiters, offsets, or limits.
type AuditStoragePort interface {
	UploadCreateOnly(context.Context, BucketIdentity, AuditObjectName, []byte) (ObjectDescriptor, error)
	ReadObject(context.Context, BucketIdentity, AuditObjectName) ([]byte, ObjectDescriptor, bool, error)
	ListAuditPrefix(context.Context, BucketIdentity, TypedAuditPrefix) ([]string, error)
}

type PortAuditEvidenceStore struct {
	port     AuditStoragePort
	identity BucketIdentity
}

func NewPortAuditEvidenceStore(port AuditStoragePort, identity BucketIdentity) *PortAuditEvidenceStore {
	return &PortAuditEvidenceStore{port: port, identity: identity}
}

func (store *PortAuditEvidenceStore) Create(ctx context.Context, name AuditObjectName, content []byte) (ObjectDescriptor, error) {
	if store == nil || store.port == nil || name.value == "" {
		return ObjectDescriptor{}, ErrInvalidStoreRequest
	}
	return store.port.UploadCreateOnly(ctx, store.identity, name, content)
}

func (store *PortAuditEvidenceStore) Read(ctx context.Context, name AuditObjectName) (StoredObject, error) {
	if store == nil || store.port == nil || name.value == "" {
		return StoredObject{}, ErrInvalidStoreRequest
	}
	content, descriptor, exists, err := store.port.ReadObject(ctx, store.identity, name)
	if err != nil {
		return StoredObject{}, err
	}
	if !exists {
		return StoredObject{}, fmt.Errorf("%w: %s", ErrObjectNotFound, name)
	}
	return StoredObject{Descriptor: descriptor, Content: content}, nil
}

func (store *PortAuditEvidenceStore) List(ctx context.Context, prefix TypedAuditPrefix) ([]AuditObjectName, error) {
	if store == nil || store.port == nil || prefix.value == "" {
		return nil, ErrInvalidStoreRequest
	}
	raw, err := store.port.ListAuditPrefix(ctx, store.identity, prefix)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(raw))
	result := make([]AuditObjectName, len(raw))
	for index, name := range raw {
		if !strings.HasPrefix(name, prefix.value) || !validListedAuditName(name) {
			return nil, fmt.Errorf("%w: provider returned name outside typed prefix", ErrInvalidStoreRequest)
		}
		if _, duplicate := seen[name]; duplicate {
			return nil, fmt.Errorf("%w: provider returned duplicate audit name", ErrInvalidStoreRequest)
		}
		seen[name] = struct{}{}
		result[index] = AuditObjectName{value: name}
	}
	return result, nil
}

func validListedAuditName(value string) bool {
	if value == "" || len(value) > 512 || strings.Contains(value, "..") ||
		strings.Contains(value, "//") || strings.ContainsRune(value, '\\') {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) || unicode.IsSpace(character) {
			return false
		}
	}
	return true
}

var _ AuditEvidenceStore = (*PortAuditEvidenceStore)(nil)

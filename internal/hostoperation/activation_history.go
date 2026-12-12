// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/thelostorbital/ctrldb/internal/hostsystemd"
)

// activationHistory retains original file identities for the complete native
// installation journal. It conveys historical evidence only, never authority
// to start services. Enrollment, current host custody and fences are separate.
const activationBootName = "activation.boot.json"

type activationBootRecord struct {
	Schema              string    `json:"schema"`
	ClaimSHA256         string    `json:"claimSHA256"`
	AuthorizationSHA256 string    `json:"authorizationSHA256"`
	BootID              string    `json:"bootId"`
	RecordedAt          time.Time `json:"recordedAt"`
}

type activationHistory struct {
	records map[string]enrollmentFileRecord
	bootID  string
}

func readActivationHistory(root *os.Root, proof *SignedBootAuthorization, now time.Time) (activationHistory, error) {
	fail := func() (activationHistory, error) { return activationHistory{}, errActivation }
	if root == nil || proof == nil || now.IsZero() || now.Location() != time.UTC || verifyVisibleBootRoot(root) != nil {
		return fail()
	}
	units, err := grantAutomation(proof.Configuration(), proof.SessionKeySHA256())
	if err != nil {
		return fail()
	}
	names := []string{"activation.automation.intent.json"}
	for i := 1; i <= 4; i++ {
		names = append(names, fmt.Sprintf("activation.automation.%02d.json", i))
	}
	history := activationHistory{records: map[string]enrollmentFileRecord{}}
	receipts := make([]hostsystemd.AutomationReceipt, 0, 5)
	for _, name := range names {
		before, err := root.Lstat(name)
		if err != nil {
			return fail()
		}
		raw, err := readEnrollmentFile(root, name, 64<<10)
		if err != nil {
			return fail()
		}
		after, err := root.Lstat(name)
		if err != nil || !os.SameFile(before, after) {
			return fail()
		}
		var record activationAutomationRecord
		if json.Unmarshal(raw, &record) != nil {
			return fail()
		}
		canonical, err := json.Marshal(record)
		if err != nil || !bytes.Equal(raw, canonical) || record.Schema != "HostActivationAutomationV1" || record.ClaimSHA256 != proof.grant.ClaimSHA256 || record.AuthorizationSHA256 != proof.SHA256() {
			return fail()
		}
		history.records[name] = enrollmentFileRecord{raw, after}
		receipts = append(receipts, record.Receipt)
	}
	if !units.VerifyAutomationHistory(receipts[0], receipts[1:], proof.grant.IssuedAt, now) {
		return fail()
	}
	before, err := root.Lstat(activationBootName)
	if err != nil {
		return fail()
	}
	raw, err := readEnrollmentFile(root, activationBootName, 4096)
	if err != nil {
		return fail()
	}
	after, err := root.Lstat(activationBootName)
	if err != nil || !os.SameFile(before, after) {
		return fail()
	}
	var boot activationBootRecord
	if json.Unmarshal(raw, &boot) != nil {
		return fail()
	}
	canonical, err := json.Marshal(boot)
	if err != nil || !bytes.Equal(raw, canonical) || boot.Schema != "HostActivationBootV1" || boot.ClaimSHA256 != proof.grant.ClaimSHA256 || boot.AuthorizationSHA256 != proof.SHA256() || !bootIDPattern.MatchString(boot.BootID) || boot.RecordedAt.IsZero() || boot.RecordedAt.Location() != time.UTC || boot.RecordedAt.Before(receipts[4].ObservedAt) || boot.RecordedAt.After(now) {
		return fail()
	}
	history.records[activationBootName] = enrollmentFileRecord{raw, after}
	history.bootID = boot.BootID
	if history.revalidate(root) != nil {
		return fail()
	}
	return history, nil
}
func (h activationHistory) revalidate(root *os.Root) error {
	if root == nil || len(h.records) != 6 || verifyVisibleBootRoot(root) != nil {
		return errActivation
	}
	// Refuse extra, malformed or partial sequence entries instead of ignoring
	// an interrupted attempt after a seemingly successful record.
	directory, err := root.Open(".")
	if err != nil {
		return errActivation
	}
	entries, err := directory.ReadDir(16385)
	closeErr := directory.Close()
	if err != nil && !errors.Is(err, io.EOF) || closeErr != nil || len(entries) > 16384 {
		return errActivation
	}
	count, bootCount := 0, 0
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "activation.automation.") && !strings.HasPrefix(entry.Name(), "activation.boot.") {
			continue
		}
		if _, ok := h.records[entry.Name()]; !ok || !entry.Type().IsRegular() {
			return errActivation
		}
		if entry.Name() == activationBootName {
			bootCount++
		} else {
			count++
		}
	}
	if count != 5 || bootCount != 1 || !bootIDPattern.MatchString(h.bootID) {
		return errActivation
	}
	for name, saved := range h.records {
		current, err := root.Lstat(name)
		if err != nil || !os.SameFile(saved.identity, current) {
			return errActivation
		}
		raw, err := readEnrollmentFile(root, name, int64(len(saved.data)))
		after, afterErr := root.Lstat(name)
		if err != nil || afterErr != nil || !os.SameFile(saved.identity, after) || !bytes.Equal(raw, saved.data) {
			return errActivation
		}
	}
	return nil
}

// loadActivatedBoot extends historical enrollment with the complete original
// activation journal. It does not reinterpret the expired installation window
// as new authority or replace live startup/exclusion checks.
func loadActivatedBoot(root *os.Root, pin string, now time.Time) (*SignedBootAuthorization, map[string]enrollmentFileRecord, activationHistory, error) {
	proof, records, err := loadEnrolledBoot(root, pin, now)
	if err != nil {
		return nil, nil, activationHistory{}, errBootAuthorization
	}
	activation, err := readActivationHistory(root, proof, now)
	if err != nil || revalidateBootEnrollment(root, records) != nil {
		return nil, nil, activationHistory{}, errBootAuthorization
	}
	return proof, records, activation, nil
}

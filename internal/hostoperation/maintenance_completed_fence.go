// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import (
	"bytes"
	"context"
	"os"

	"github.com/thelostorbital/ctrldb/internal/host"
	"github.com/thelostorbital/ctrldb/internal/hostlayout"
	"github.com/thelostorbital/ctrldb/internal/walltime"
)

// The expected authorization hash comes from the caller's already verified
// enrollment or retained boot journal. Reading a key from this directory never
// lets the completion journal choose its own identity.
func completedMaintenanceFence(root *os.Root, authorizationSHA string) bool {
	if root == nil || !hashPattern.MatchString(authorizationSHA) || verifyVisibleBootRoot(root) != nil {
		return false
	}
	key, err := readEnrollmentFile(root, "controller-session.pub", 32)
	if err != nil || len(key) != 32 {
		return false
	}
	now := walltime.Now()
	proof, enrollment, activation, err := loadActivatedBoot(root, maintenanceDigest(key), now)
	if err != nil || proof.SHA256() != authorizationSHA || root.Name() != proof.Configuration().StackDirectory ||
		!bytes.Equal(key, enrollment["controller-session.pub"].data) {
		return false
	}
	c := proof.Configuration()
	layout, err := hostlayout.New(c.StackDirectory, c.DataMount)
	if err != nil {
		return false
	}
	engine, err := host.RenderEngine(layout)
	if err != nil || engine.SHA256() != c.EngineSHA256 || engine.RuntimeSHA256() != c.RuntimeSHA256 {
		return false
	}
	services, err := loadMaintenanceServices(root, proof, enrollment, now)
	if err != nil {
		return false
	}
	storage, err := enrolledHealthStorage(proof, enrollment)
	if err != nil {
		return false
	}
	bucket, prefix := maintenanceBackupTarget(storage.JSON())
	if bucket == "" || prefix == "" {
		return false
	}
	expected := maintenanceResumeInputs{engine, services, bucket, prefix}
	child, err := openRootOwnedDirectory(root, maintenanceResumeDirectory)
	if err != nil {
		return false
	}
	info, statErr := child.Stat(".")
	raw, readErr := readEnrollmentFile(child, resumeStepName(0), maxMaintenanceStopSealBytes)
	closeErr := child.Close()
	var first maintenanceResumeRecord
	var intent maintenanceResumeIntent
	if statErr != nil || readErr != nil || closeErr != nil ||
		!decodeAutomationRecord(raw, &first) || !decodeAutomationRecord(first.Payload, &intent) {
		return false
	}
	request, err := ParseMaintenanceRequest(intent.Request, first.RecordedAt)
	if err != nil || !request.matchesEnrollment(proof, enrollment) {
		return false
	}
	j, err := readMaintenanceResumeJournal(root, first.OperationID, first.BootID, true)
	if err != nil {
		return false
	}
	defer j.close()
	if !os.SameFile(info, j.directoryInfo) || !bytes.Equal(raw, j.records[0].data) {
		return false
	}
	// Replay admission at its original time. This proves provenance only; the
	// ordinary actor separately requires fresh native state and released owner.
	ctx := context.Background()
	history, err := readMaintenanceResumeHistory(ctx, root, request, authorizationSHA, j.bootID, expected, first.RecordedAt)
	if err != nil || !completedMaintenanceStoppedBoot(root, activation, history, authorizationSHA, engine) {
		return false
	}
	completed, err := verifyCompletedMaintenanceResume(ctx, j, history, expected, now)
	return err == nil && completed.Boot.AuthorizationSHA256 == authorizationSHA &&
		completed.Boot.BootID != activation.bootID && j.revalidate() == nil && history.stopped.checkJournal() == nil &&
		revalidateBootEnrollment(root, enrollment) == nil && activation.revalidate(root) == nil &&
		services.revalidate(root) == nil && verifyVisibleBootRoot(root) == nil
}

func completedMaintenanceStoppedBoot(root *os.Root, activation activationHistory, history *maintenanceResumeHistory,
	authorizationSHA string, engine host.EngineFiles) bool {
	if root == nil || history == nil || !hashPattern.MatchString(authorizationSHA) ||
		history.seal.AuthorizationSHA256 != authorizationSHA || history.seal.EngineSHA256 != engine.SHA256() ||
		engine.SHA256() == "" || !bootIDPattern.MatchString(activation.bootID) {
		return false
	}
	id := history.seal.StoppedBootID
	if id == activation.bootID {
		return true
	}
	// Inspect only this operation's stopped boot. A later native boot may
	// currently be writing its own journal under the same automation gate.
	parent, err := openBootRuns(root)
	if err != nil {
		return false
	}
	defer func() { _ = parent.Close() }()
	parentInfo, err := parent.Stat(".")
	if err != nil {
		return false
	}
	child, err := openBootRun(parent, id)
	if err != nil {
		return false
	}
	defer func() { _ = child.Close() }()
	childInfo, err := child.Stat(".")
	if err != nil || verifyBootHistory(child, id, authorizationSHA, engine, history.seal.RecordedAt) != nil {
		return false
	}
	childAfter, childErr := parent.Lstat(id)
	parentAfter, parentErr := root.Lstat(bootRunsDirectory)
	return childErr == nil && parentErr == nil && os.SameFile(childInfo, childAfter) && os.SameFile(parentInfo, parentAfter)
}

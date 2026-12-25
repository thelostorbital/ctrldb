// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package hostoperation

import "os"

// Read-only historical file pins. This never recreates live resume custody.
// A complete read requires the final stage; a pre-completion read requires
// exactly its thirteen predecessors. Unknown or partial files always refuse.
func readMaintenanceResumeJournal(root *os.Root, operation, bootID string, complete bool) (*maintenanceResumeJournal, error) {
	if root == nil || !operationPattern.MatchString(operation) || !bootIDPattern.MatchString(bootID) ||
		bootID == "00000000-0000-0000-0000-000000000000" || verifyVisibleBootRoot(root) != nil {
		return nil, ErrMaintenanceRequest
	}
	child, err := openRootOwnedDirectory(root, maintenanceResumeDirectory)
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	j := &maintenanceResumeJournal{root: root, child: child, operation: operation, bootID: bootID}
	good := false
	defer func() {
		if !good {
			j.close()
		}
	}()
	j.directoryInfo, err = child.Stat(".")
	if err != nil {
		return nil, ErrMaintenanceRequest
	}
	read := func(name string) (enrollmentFileRecord, error) {
		before, err := child.Lstat(name)
		if err != nil {
			return enrollmentFileRecord{}, err
		}
		raw, err := readEnrollmentFile(child, name, maxMaintenanceStopSealBytes)
		after, statErr := child.Lstat(name)
		if err != nil || statErr != nil || !os.SameFile(before, after) {
			return enrollmentFileRecord{}, ErrMaintenanceRequest
		}
		return enrollmentFileRecord{data: raw, identity: after}, nil
	}
	count := len(maintenanceResumeSteps) - 1
	if complete {
		count++
	}
	for index := range count {
		record, err := read(resumeStepName(index))
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
		j.records = append(j.records, record)
	}
	for index := range 64 {
		record, err := read(resumeRefreshName(index))
		if os.IsNotExist(err) {
			break
		}
		if err != nil {
			return nil, ErrMaintenanceRequest
		}
		j.refreshes = append(j.refreshes, record)
	}
	if j.revalidate() != nil {
		return nil, ErrMaintenanceRequest
	}
	good = true
	return j, nil
}

// Copyright 2026 CtrlBoard.dev
// SPDX-License-Identifier: Apache-2.0
package provision

// deploymentServices are every Google API the supported apply calls in the
// target project. Only reviewed missing members are enabled; none is ever
// disabled by CtrlDB, because other workloads may depend on it.
var deploymentServices = []string{
	"cloudresourcemanager.googleapis.com",
	"compute.googleapis.com",
	"iam.googleapis.com",
	"iap.googleapis.com",
	"monitoring.googleapis.com",
	"oslogin.googleapis.com",
	"secretmanager.googleapis.com",
	"storage.googleapis.com",
	"storagetransfer.googleapis.com",
}

// DeploymentServices returns the fixed, sorted service list.
func DeploymentServices() []string { return append([]string(nil), deploymentServices...) }

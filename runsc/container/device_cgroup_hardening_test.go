package container

import (
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
)

func TestDeviceCgroupHardeningPatch04(t *testing.T) {
	loadEPERM := fmt.Errorf(
		"%w: %w", cgroup.ErrDeviceFilterLoad, unix.EPERM)
	loadEINVAL := fmt.Errorf(
		"%w: %w", cgroup.ErrDeviceFilterLoad, unix.EINVAL)
	loadEACCES := fmt.Errorf(
		"%w: %w", cgroup.ErrDeviceFilterLoad, unix.EACCES)

	const nested uint64 = 4026532440

	tests := []struct {
		name   string
		policy config.DeviceCgroupPolicy
		err    error
		inode  uint64
		want   bool
	}{
		{"nested_eperm", config.DeviceCgroupBestEffort, loadEPERM, nested, true},
		{"enforce_eperm", config.DeviceCgroupEnforce, loadEPERM, nested, false},
		{"skip_eperm", config.DeviceCgroupSkip, loadEPERM, nested, false},
		{"initial_namespace", config.DeviceCgroupBestEffort, loadEPERM, initialUserNamespaceInode, false},
		{"unknown_namespace", config.DeviceCgroupBestEffort, loadEPERM, 0, false},
		{"load_einval", config.DeviceCgroupBestEffort, loadEINVAL, nested, false},
		{"load_eacces", config.DeviceCgroupBestEffort, loadEACCES, nested, false},
		{"generic_eperm", config.DeviceCgroupBestEffort, unix.EPERM, nested, false},
		{"attach_eperm", config.DeviceCgroupBestEffort, fmt.Errorf("attaching device filter: %w", unix.EPERM), nested, false},
		{"readonly_cgroup", config.DeviceCgroupBestEffort, unix.EROFS, nested, false},
		{"wrapped_load_eperm", config.DeviceCgroupBestEffort, fmt.Errorf("outer: %w", loadEPERM), nested, true},
		{"nil_error", config.DeviceCgroupBestEffort, nil, nested, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := canFallbackDeviceFilterLoad(
				tc.policy, tc.err, tc.inode)
			if got != tc.want {
				t.Errorf("fallback = %v, want %v", got, tc.want)
			}
		})
	}
}

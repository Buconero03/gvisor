package container

import (
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
)

type fakeDeviceRulesCgroup struct {
	cgroup.Cgroup

	err   error
	calls int
	count int
}

func (f *fakeDeviceRulesCgroup) AllowDevices(
	rules []cgroup.DeviceRule,
) error {
	f.calls++
	f.count = len(rules)
	return f.err
}

func TestApplySandboxDeviceRulesPatch04(t *testing.T) {
	loadEPERM := fmt.Errorf(
		"%w: %w",
		cgroup.ErrDeviceFilterLoad,
		unix.EPERM,
	)

	tests := []struct {
		name          string
		policy        config.DeviceCgroupPolicy
		err           error
		fallback      bool
		wantError     bool
		wantDecisions int
	}{
		{
			name:   "success",
			policy: config.DeviceCgroupEnforce,
		},
		{
			name:          "enforce_load_eperm",
			policy:        config.DeviceCgroupEnforce,
			err:           loadEPERM,
			wantError:     true,
			wantDecisions: 1,
		},
		{
			name:          "best_effort_allowed_fallback",
			policy:        config.DeviceCgroupBestEffort,
			err:           loadEPERM,
			fallback:      true,
			wantDecisions: 1,
		},
		{
			name:          "best_effort_rejected_fallback",
			policy:        config.DeviceCgroupBestEffort,
			err:           loadEPERM,
			wantError:     true,
			wantDecisions: 1,
		},
		{
			name:          "best_effort_einval",
			policy:        config.DeviceCgroupBestEffort,
			err:           unix.EINVAL,
			wantError:     true,
			wantDecisions: 1,
		},
		{
			name:   "best_effort_attach_eperm",
			policy: config.DeviceCgroupBestEffort,
			err: fmt.Errorf(
				"attaching device filter: %w",
				unix.EPERM,
			),
			wantError:     true,
			wantDecisions: 1,
		},
	}

	rules := []cgroup.DeviceRule{
		{Type: "c", Major: 1, Minor: 3, Access: "rw"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeDeviceRulesCgroup{err: tc.err}
			decisions := 0

			check := func(
				policy config.DeviceCgroupPolicy,
				err error,
			) bool {
				decisions++
				if policy != tc.policy {
					t.Errorf("wrong policy: %v", policy)
				}
				if !errors.Is(err, tc.err) {
					t.Errorf("unexpected error: %v", err)
				}
				return tc.fallback
			}

			err := applySandboxDeviceRules(
				tc.policy, fake, rules, check,
			)

			if (err != nil) != tc.wantError {
				t.Errorf(
					"error = %v, wantError = %v",
					err, tc.wantError,
				)
			}

			if tc.wantError && !errors.Is(err, tc.err) {
				t.Errorf("error not preserved: %v", err)
			}

			if fake.calls != 1 {
				t.Errorf(
					"AllowDevices calls = %d, want 1",
					fake.calls,
				)
			}

			if fake.count != len(rules) {
				t.Errorf("device rules not forwarded")
			}

			if decisions != tc.wantDecisions {
				t.Errorf(
					"fallback decisions = %d, want %d",
					decisions, tc.wantDecisions,
				)
			}
		})
	}
}

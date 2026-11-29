// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package container

import (
	"errors"
	"slices"
	"strings"
	"testing"

	specs "github.com/opencontainers/runtime-spec/specs-go"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/runsc/cgroup"
	"gvisor.dev/gvisor/runsc/config"
)

func TestParseDeviceMajors(t *testing.T) {
	const procDevices = `Character devices:
  1 mem
195 nvidia
235 nvidia-caps
510 nvidia-uvm

Block devices:
  8 sd
`
	got, err := parseDeviceMajors(strings.NewReader(procDevices), []string{"nvidia-uvm", "nvidia-caps"})
	if err != nil {
		t.Fatalf("parseDeviceMajors(): %v", err)
	}
	if want := []int64{235, 510}; !slices.Equal(got, want) {
		t.Errorf("parseDeviceMajors() = %v, want %v", got, want)
	}
}

type deviceTestCgroup struct {
	cgroup.Cgroup
	err   error
	rules []cgroup.DeviceRule
}

func (cg *deviceTestCgroup) AllowDevices(rules []cgroup.DeviceRule) error {
	cg.rules = rules
	return cg.err
}

func TestDeviceCgroupPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		policy     config.DeviceCgroupPolicy
		rootless   bool
		installErr error
		wantErr    error
		wantRules  bool
	}{
		{"enforce", config.DeviceCgroupEnforce, false, nil, nil, true},
		{"enforce-denied", config.DeviceCgroupEnforce, false, unix.EPERM, unix.EPERM, true},
		{"rootless-enforce-denied", config.DeviceCgroupEnforce, true, unix.EPERM, unix.EPERM, true},
		{"best-effort", config.DeviceCgroupBestEffort, false, nil, nil, true},
		{"best-effort-denied", config.DeviceCgroupBestEffort, false, unix.EPERM, nil, true},
		{"rootless-best-effort-io-error", config.DeviceCgroupBestEffort, true, unix.EIO, nil, true},
		{"skip", config.DeviceCgroupSkip, false, unix.EPERM, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs strings.Builder
			previous := log.Log().Emitter
			log.SetTarget(&log.Writer{Next: &logs})
			defer log.SetTarget(previous)
			cg := &deviceTestCgroup{err: tc.installErr}
			conf := &config.Config{Platform: "systrap", Rootless: tc.rootless, DeviceCgroup: tc.policy}
			if err := allowDevices(conf, cg, &specs.Spec{}); !errors.Is(err, tc.wantErr) {
				t.Errorf("allowDevices: got %v, want %v", err, tc.wantErr)
			}
			wantWarning := tc.policy == config.DeviceCgroupSkip || (tc.policy == config.DeviceCgroupBestEffort && tc.installErr != nil)
			if got := strings.Contains(logs.String(), "SECURITY:"); got != wantWarning {
				t.Errorf("security warning: got %t, want %t (logs: %q)", got, wantWarning, logs.String())
			}
			if got := len(cg.rules) != 0; got != tc.wantRules {
				t.Errorf("attempted to install device rules: got %t, want %t", got, tc.wantRules)
			}
		})
	}
}

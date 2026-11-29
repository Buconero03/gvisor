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

package cgroup

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/test/capabilitytest"
)

func TestDeviceFilter(t *testing.T) {
	got, err := deviceFilter([]DeviceRule{
		{Type: "c", Major: 1, Minor: 3, Access: "rw"},
		{Type: "b", Major: 8, Minor: DeviceAny, Access: "rwm"},
	})
	if err != nil {
		t.Fatalf("deviceFilter(): %v", err)
	}
	jump := func(i insn, off int16) insn {
		i.Off = off
		return i
	}
	want := []insn{
		ldxw(r2, r1, 0),
		alu32(unix.BPF_AND, r2, 0xffff),
		ldxw(r3, r1, 0),
		alu32(unix.BPF_RSH, r3, 16),
		ldxw(r4, r1, 4),
		ldxw(r5, r1, 8),
		// c 1:3 rw
		jump(jneImm(r2, unix.BPF_DEVCG_DEV_CHAR), 7),
		mov32(r1, r3),
		alu32(unix.BPF_AND, r1, unix.BPF_DEVCG_ACC_READ|unix.BPF_DEVCG_ACC_WRITE),
		jump(jneReg(r1, r3), 4),
		jump(jneImm(r4, 1), 3),
		jump(jneImm(r5, 3), 2),
		alu32(unix.BPF_MOV, r0, 1),
		exit,
		// b 8:* rwm
		jump(jneImm(r2, unix.BPF_DEVCG_DEV_BLOCK), 3),
		jump(jneImm(r4, 8), 2),
		alu32(unix.BPF_MOV, r0, 1),
		exit,
		// Deny everything else.
		alu32(unix.BPF_MOV, r0, 0),
		exit,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("deviceFilter() diff (-want +got):\n%s", diff)
	}
}

func TestDeviceFilterInvalid(t *testing.T) {
	for _, r := range []DeviceRule{
		{Type: "a", Major: 1, Minor: 3, Access: "rw"},
		{Type: "c", Major: 1, Minor: 3, Access: "rx"},
		{Type: "c", Major: 1, Minor: 3, Access: ""},
		{Type: "c", Major: 1 << 40, Minor: 3, Access: "rw"},
	} {
		if _, err := deviceFilter([]DeviceRule{r}); err == nil {
			t.Errorf("deviceFilter(%q) succeeded, want error", r)
		}
	}
}

func TestAllowDevicesUnprivilegedInInitialUserNamespace(t *testing.T) {
	ns, err := os.Readlink("/proc/self/ns/user")
	if err != nil {
		t.Fatal(err)
	}
	// Check the test environment independently of inNestedUserNamespace.
	if ns != "user:[4026531837]" {
		t.Skipf("requires the initial user namespace, running in %s", ns)
	}
	capabilitytest.DropEffective(t, unix.CAP_SYS_ADMIN)
	capabilitytest.DropEffective(t, unix.CAP_BPF)
	cg := &cgroupV2{Mountpoint: t.TempDir()}
	if err := cg.AllowDevices(nil); !errors.Is(err, unix.EPERM) {
		t.Errorf("AllowDevices: got %v, want EPERM", err)
	}
}

func TestAllowDevicesInUserNamespace(t *testing.T) {
	const dirEnv = "GVISOR_TEST_DEVICE_CGROUP_DIR"
	if dir := os.Getenv(dirEnv); dir != "" {
		cg := &cgroupV2{Mountpoint: dir}
		rules := []DeviceRule{{Type: "c", Major: 1, Minor: 3, Access: "rw"}}
		if err := cg.AllowDevices(rules); err != nil {
			t.Fatalf("AllowDevices: %v", err)
		}
		return
	}

	// The BPF load is denied before an attach is attempted, so a temporary
	// directory suffices in place of a cgroup directory.
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestAllowDevicesInUserNamespace$")
	cmd.Env = []string{dirEnv + "=" + t.TempDir()}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags:                 unix.CLONE_NEWUSER,
		UidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Geteuid(), Size: 1}},
		GidMappings:                []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getegid(), Size: 1}},
		GidMappingsEnableSetgroups: false,
	}
	out, err := cmd.CombinedOutput()
	for _, unsupported := range []error{os.ErrPermission, unix.ENOSYS, unix.EINVAL, unix.ENOSPC, unix.EUSERS} {
		if errors.Is(err, unsupported) {
			t.Skipf("Cannot create a user namespace: %v", err)
		}
	}
	if err != nil {
		t.Fatalf("AllowDevices in a nested user namespace: %v\n%s", err, out)
	}
}

package cgroup

import (
	"errors"
	"testing"

	"golang.org/x/sys/unix"
)

func TestDeviceFilterLoadClassificationPatch04(t *testing.T) {
	tests := []struct {
		name    string
		loadErr error
	}{
		{"success", nil},
		{"eperm", unix.EPERM},
		{"einval", unix.EINVAL},
		{"eacces", unix.EACCES},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fd, err := loadDeviceFilter(
				nil,
				func([]insn) (int, error) {
					if tc.loadErr != nil {
						return -1, tc.loadErr
					}
					return 42, nil
				},
			)

			if tc.loadErr == nil {
				if err != nil || fd != 42 {
					t.Fatalf("got (%d, %v), want (42, nil)", fd, err)
				}
				return
			}

			if fd != -1 {
				t.Errorf("fd = %d, want -1", fd)
			}

			if !errors.Is(err, ErrDeviceFilterLoad) {
				t.Errorf("missing ErrDeviceFilterLoad: %v", err)
			}

			if !errors.Is(err, tc.loadErr) {
				t.Errorf("underlying errno not preserved: %v", err)
			}
		})
	}
}

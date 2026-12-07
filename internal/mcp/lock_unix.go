//go:build !windows

package mcp

import (
	"fmt"
	"os"
	"syscall"
)

// acquireCredLock acquires an OS-managed advisory exclusive lock on credPath + ".lock".
// The OS automatically releases the lock if the owning process exits or crashes.
func acquireCredLock(credPath string) (func(), error) {
	lockPath := credPath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening credentials lock %s: %w", lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("locking credentials %s: %w", lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

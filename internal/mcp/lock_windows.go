//go:build windows

package mcp

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

const lockfileExclusiveLock = 0x00000002

// acquireCredLock acquires an OS-managed exclusive byte-range lock on credPath + ".lock".
// Windows automatically releases the lock handle when the owning process terminates.
func acquireCredLock(credPath string) (func(), error) {
	lockPath := credPath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening credentials lock %s: %w", lockPath, err)
	}
	var ol syscall.Overlapped
	r1, _, callErr := procLockFileEx.Call(
		f.Fd(),
		uintptr(lockfileExclusiveLock),
		0,
		1,
		0,
		uintptr(unsafe.Pointer(&ol)),
	)
	if r1 == 0 {
		_ = f.Close()
		return nil, fmt.Errorf("locking credentials %s: %w", lockPath, callErr)
	}
	return func() {
		var uol syscall.Overlapped
		_, _, _ = procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&uol)))
		_ = f.Close()
	}, nil
}

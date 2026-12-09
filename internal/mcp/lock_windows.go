//go:build windows

package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = modKernel32.NewProc("LockFileEx")
	procUnlockFileEx = modKernel32.NewProc("UnlockFileEx")
)

const (
	lockfileFailImmediately = 0x00000001
	lockfileExclusiveLock   = 0x00000002
)

// acquireCredLock acquires an OS-managed exclusive byte-range lock on credPath + ".lock",
// polling non-blockingly until ctx expires (without overlapped event handles).
func acquireCredLock(ctx context.Context, credPath string) (func(), error) {
	lockPath := credPath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening credentials lock %s: %w", lockPath, err)
	}
	for {
		var ol syscall.Overlapped
		r1, _, callErr := procLockFileEx.Call(
			f.Fd(),
			uintptr(lockfileExclusiveLock|lockfileFailImmediately),
			0,
			1,
			0,
			uintptr(unsafe.Pointer(&ol)),
		)
		if r1 != 0 {
			return func() {
				var uol syscall.Overlapped
				_, _, _ = procUnlockFileEx.Call(f.Fd(), 0, 1, 0, uintptr(unsafe.Pointer(&uol)))
				_ = f.Close()
			}, nil
		}
		if ctx.Err() != nil {
			_ = f.Close()
			return nil, fmt.Errorf("locking credentials %s: %w (%v)", lockPath, ctx.Err(), callErr)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("locking credentials %s: %w", lockPath, ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func currentUserSDDL() (string, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return "", fmt.Errorf("opening process token: %w", err)
	}
	defer func() { _ = token.Close() }()
	tu, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("querying token user: %w", err)
	}
	// Protected DACL granting Full Access only to the current user SID.
	return fmt.Sprintf("D:P(A;;FA;;;%s)", tu.User.Sid.String()), nil
}

// createPrivateTempFile creates a temporary file in dir with a Windows DACL restricted
// to the current user before any bytes are written.
func createPrivateTempFile(dir string) (*os.File, error) {
	sddl, err := currentUserSDDL()
	if err != nil {
		return nil, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("building private security descriptor: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	tmpPath := filepath.Join(dir, ".credentials-"+hex.EncodeToString(rnd[:])+".tmp")
	pathUTF16, err := windows.UTF16PtrFromString(tmpPath)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		pathUTF16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		sa,
		windows.CREATE_NEW,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("creating private temp credentials file: %w", err)
	}
	return os.NewFile(uintptr(h), tmpPath), nil
}

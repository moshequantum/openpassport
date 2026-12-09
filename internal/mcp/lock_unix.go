//go:build !windows

package mcp

import (
	"context"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// acquireCredLock acquires an OS-managed advisory exclusive lock on credPath + ".lock",
// polling non-blockingly until ctx expires.
func acquireCredLock(ctx context.Context, credPath string) (func(), error) {
	lockPath := credPath + ".lock"
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening credentials lock %s: %w", lockPath, err)
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			_ = f.Close()
			return nil, fmt.Errorf("locking credentials %s: %w", lockPath, err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("locking credentials %s: %w", lockPath, ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

func createPrivateTempFile(dir string) (*os.File, error) {
	tmp, err := os.CreateTemp(dir, ".credentials-*.tmp")
	if err != nil {
		return nil, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		name := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(name)
		return nil, err
	}
	return tmp, nil
}

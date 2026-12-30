package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"
)

// ErrUnavailable means persistence cannot be prepared or opened.
var ErrUnavailable = errors.New("session storage unavailable")

// ErrBusy means another process holds the lock.
var ErrBusy = errors.New("session lock busy")

// Lock leaves the inode in place so every process locks the same file.
func Lock(ctx context.Context, path string, wait bool) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot open session lock", ErrUnavailable)
	}
	for {
		if err = ctx.Err(); err != nil {
			f.Close()
			return nil, err
		}
		err = tryLock(f)
		if err == nil {
			return func() { unlock(f); f.Close() }, nil
		}
		if !errors.Is(err, ErrBusy) || !wait {
			f.Close()
			return nil, err
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			f.Close()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

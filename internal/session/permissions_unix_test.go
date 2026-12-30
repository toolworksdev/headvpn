//go:build !windows

package session

import (
	"os"
	"syscall"
	"testing"
)

type foreignInfo struct {
	os.FileInfo
	stat syscall.Stat_t
}

func (f foreignInfo) Sys() any { return &f.stat }

func TestForeignOwnerIgnored(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "private")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	foreign := foreignInfo{FileInfo: st, stat: *st.Sys().(*syscall.Stat_t)}
	foreign.stat.Uid++
	if private(foreign) {
		t.Fatal("foreign owner accepted")
	}
}

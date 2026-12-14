//go:build unix

package compliance_test

import (
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"testing"

	"nexus-gateway/internal/compliance"
)

// The file size limit makes the write stop halfway through a line, as on a
// full disk.
func TestChain_FailedWriteLeavesNoGap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.jsonl")
	c, err := compliance.OpenChain(path, 6)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Append(compliance.Record{Event: "a"}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	full := limit
	full.Cur = uint64(info.Size()) + 20
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &full); err != nil {
		t.Skipf("cannot limit the file size: %v", err)
	}
	_, appendErr := c.Append(compliance.Record{Event: "b"})
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
		t.Fatal(err)
	}
	if appendErr == nil {
		t.Fatal("append on a full disk must fail")
	}

	if _, err := c.Append(compliance.Record{Event: "c"}); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if n, err := compliance.VerifyChain(path); err != nil || n != 2 {
		t.Fatalf("chain must stay valid after a failed write: n=%d err=%v", n, err)
	}
}

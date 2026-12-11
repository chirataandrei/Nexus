// Package compliance is the audit ledger: an append-only JSONL file in
// which every record carries the hash of the previous one (EU AI Act,
// Article 12), plus the kill switch built on top of it.
package compliance

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// genesisHash is the prev_hash of the first record.
const genesisHash = "nexus-trust-protocol-compliance-genesis-2026"

type Record struct {
	Sequence  int64     `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"` // request_received | response_returned | request_rejected | agent_suspended | agent_resumed

	// ClaimedAgentID comes from an unauthenticated header; VerifiedAgentID
	// from the token. Both are kept so a mismatch shows up.
	ClaimedAgentID  string `json:"claimed_agent_id,omitempty"`
	VerifiedAgentID string `json:"verified_agent_id,omitempty"`
	TaskID          string `json:"task_id,omitempty"`
	SPIFFEID        string `json:"spiffe_id,omitempty"`
	JTI             string `json:"jti,omitempty"`
	UpstreamName    string `json:"upstream_name,omitempty"`
	Tool            string `json:"tool,omitempty"` // the JSON-RPC/MCP method called, if any
	HTTPMethod      string `json:"http_method,omitempty"`
	Path            string `json:"path,omitempty"`

	// PromptSHA256 covers the whole body; PromptExcerpt may be truncated.
	PromptSHA256     string `json:"prompt_sha256,omitempty"`
	PromptExcerpt    string `json:"prompt_excerpt,omitempty"`
	PromptTruncated  bool   `json:"prompt_truncated,omitempty"`
	PromptBytesTotal int    `json:"prompt_bytes_total,omitempty"`

	Decision   string `json:"decision,omitempty"` // allowed | rejected
	Reason     string `json:"reason,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`

	CumulativeSpendUSDToday float64 `json:"cumulative_spend_usd_today,omitempty"`

	// Only set on kill-switch events.
	Operator         string `json:"operator,omitempty"`
	SuspensionReason string `json:"suspension_reason,omitempty"`

	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

type Chain struct {
	mu       sync.Mutex
	file     *os.File
	path     string
	lastHash string
	seq      int64
	anchor   *anchorer // nil until EnableAnchoring

	// Group commit: records are written in order under mu, then every
	// writer waiting at that moment shares one fsync. See waitDurable.
	written  atomic.Int64 // highest seq written to the file (maybe not yet synced)
	syncMu   sync.Mutex   // guards the fields below; never held while taking mu
	syncCond *sync.Cond
	synced   int64 // highest seq known to be on disk
	syncing  bool  // a goroutine is inside file.Sync right now
	syncErr  error // first fsync failure; the chain refuses writes after it
}

// OpenChain opens or creates the ledger at path. An existing file is
// verified first, and any break in it is an error. Retention is only
// checked here, nothing is purged.
func OpenChain(path string, retentionMonths int) (*Chain, error) {
	if retentionMonths < 6 {
		return nil, fmt.Errorf("compliance: retention must be at least 6 months, got %d", retentionMonths)
	}

	lastSeq, lastHash, err := scanChain(path)
	if err != nil {
		return nil, fmt.Errorf("compliance: chain %s failed verification: %w", path, err)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("compliance: cannot open chain %s: %w", path, err)
	}

	c := &Chain{
		file:     f,
		path:     path,
		lastHash: lastHash,
		seq:      lastSeq,
		synced:   lastSeq,
	}
	c.syncCond = sync.NewCond(&c.syncMu)
	c.written.Store(lastSeq)
	return c, nil
}

// Close writes a final anchor and closes the file.
func (c *Chain) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.anchorLocked(); err != nil {
		slog.Error("nexus.compliance.anchor_failed", "event", "anchor_failed", "error", err.Error())
	}
	return c.file.Close()
}

// Append fills in Sequence, Timestamp, PrevHash and Hash, writes the
// record and returns once it has been fsynced.
func (c *Chain) Append(rec Record) (Record, error) {
	rec, err := c.write(rec)
	if err != nil {
		return rec, err
	}
	if err := c.waitDurable(rec.Sequence); err != nil {
		return rec, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if a := c.anchor; a != nil && a.every > 0 && rec.Sequence%a.every == 0 {
		if err := c.anchorLocked(); err != nil {
			slog.Error("nexus.compliance.anchor_failed", "event", "anchor_failed", "error", err.Error())
		}
	}
	return rec, nil
}

// write appends rec to the file without waiting for fsync. seq and
// lastHash only move after a successful write, so a failure leaves no gap.
func (c *Chain) write(rec Record) (Record, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.syncMu.Lock()
	failed := c.syncErr
	c.syncMu.Unlock()
	if failed != nil {
		return rec, fmt.Errorf("compliance: chain %s is closed to writes after an earlier fsync failure (restart to re-verify it): %w", c.path, failed)
	}

	rec.Sequence = c.seq + 1
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}
	rec.PrevHash = c.lastHash
	rec.Hash = computeHash(rec)

	line, err := json.Marshal(rec)
	if err != nil {
		return rec, fmt.Errorf("compliance: cannot serialize record: %w", err)
	}
	offset, _ := c.file.Seek(0, io.SeekEnd)
	if _, err := c.file.Write(append(line, '\n')); err != nil {
		// A partial line would corrupt the chain; cut it off again.
		_ = c.file.Truncate(offset)
		return rec, fmt.Errorf("compliance: cannot write to chain %s: %w", c.path, err)
	}
	c.seq = rec.Sequence
	c.lastHash = rec.Hash
	c.written.Store(rec.Sequence)
	return rec, nil
}

// waitDurable blocks until record seq is on disk. The first waiter fsyncs
// everything written so far; the rest wait for it. Writers arriving
// during an fsync form the next batch.
//
// After a failed fsync we can't know which records made it, so the chain
// refuses further writes until a restart re-verifies the file.
func (c *Chain) waitDurable(seq int64) error {
	c.syncMu.Lock()
	defer c.syncMu.Unlock()
	for {
		if c.synced >= seq {
			return nil
		}
		if c.syncErr != nil {
			return fmt.Errorf("compliance: cannot sync chain %s to disk: %w", c.path, c.syncErr)
		}
		if c.syncing {
			c.syncCond.Wait()
			continue
		}
		c.syncing = true
		target := c.written.Load()
		c.syncMu.Unlock()
		err := c.file.Sync()
		c.syncMu.Lock()
		c.syncing = false
		if err != nil {
			c.syncErr = err
		} else if target > c.synced {
			c.synced = target
		}
		c.syncCond.Broadcast()
	}
}

// computeHash hashes the record with Hash cleared. PrevHash is included,
// so the hash also depends on the record's position.
func computeHash(rec Record) string {
	rec.Hash = ""
	b, _ := json.Marshal(rec)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// VerifyChain re-checks every hash and link in the file. On error the
// count is the sequence where the chain broke.
func VerifyChain(path string) (validRecords int64, err error) {
	validRecords, _, err = scanChain(path)
	return validRecords, err
}

func scanChain(path string) (lastSeq int64, lastHash string, err error) {
	lastHash = genesisHash
	err = readJSONL(path, func(seq int64, rec Record) error {
		lastSeq = seq
		switch {
		case rec.Sequence != seq:
			return fmt.Errorf("unexpected sequence at line %d (rec.seq=%d): records deleted or reordered", seq, rec.Sequence)
		case rec.PrevHash != lastHash:
			return fmt.Errorf("invalid prev_hash at sequence %d", seq)
		case computeHash(rec) != rec.Hash:
			return fmt.Errorf("invalid hash at sequence %d: record was modified", seq)
		}
		lastHash = rec.Hash
		return nil
	})
	if err != nil {
		return lastSeq, "", err
	}
	return lastSeq, lastHash, nil
}

// readJSONL decodes each non-empty line of path into a T and passes it to
// fn with its 1-based number. A missing file has no lines.
func readJSONL[T any](path string, fn func(n int64, v T) error) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	var n int64
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		n++
		var v T
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			return fmt.Errorf("unreadable line %d: %w", n, err)
		}
		if err := fn(n, v); err != nil {
			return err
		}
	}
	return sc.Err()
}

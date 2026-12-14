// Package compliance is the audit ledger: an append-only JSONL file in
// which every record carries the hash of the previous one (EU AI Act,
// Article 12).
//
// record.go has the record format, chain.go the writing, anchor.go the
// periodic signatures, verify.go the checks, and sink.go turns the proxy's
// events into records.
package compliance

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// genesisHash is the prev_hash of the first record.
const genesisHash = "nexus-trust-protocol-compliance-genesis-2026"

// Chain is an open ledger. Safe for concurrent use.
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
	c.tryAnchorLocked()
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
		c.tryAnchorLocked()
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

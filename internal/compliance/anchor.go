package compliance

// A hash chain alone doesn't stop someone who rewrites the whole file and
// recomputes every hash. So every so often the chain head is signed with
// a separate Ed25519 key and appended to an anchors file (and logged to
// stdout). Records after the last anchor are only covered by the chain.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"time"

	"nexus-gateway/internal/keystore"
)

type Anchor struct {
	Seq       int64     `json:"seq"`
	Hash      string    `json:"head_hash"`
	Timestamp time.Time `json:"timestamp"`
	// PrevAnchor is the digest of the previous anchor, so one can't be
	// dropped from the middle.
	PrevAnchor string `json:"prev_anchor"`
	KID        string `json:"kid"`
	Signature  string `json:"signature"` // base64 Ed25519 over message()
}

func (a Anchor) message() []byte {
	return []byte(fmt.Sprintf("nexus-anchor-v1|%d|%s|%s|%s|%s",
		a.Seq, a.Hash, a.Timestamp.UTC().Format(time.RFC3339Nano), a.PrevAnchor, a.KID))
}

func (a Anchor) digest() string {
	sum := sha256.Sum256(a.message())
	return hex.EncodeToString(sum[:])
}

type anchorer struct {
	path       string
	keys       keystore.PublicKeySet // current + retired
	priv       ed25519.PrivateKey
	kid        string
	every      int64
	lastSeq    int64
	prevDigest string
}

// EnableAnchoring checks the existing anchors against the ledger and
// fails if they disagree. every is the number of records between
// anchors; 0 means only on Anchor and Close.
func (c *Chain) EnableAnchoring(anchorPath string, priv ed25519.PrivateKey, retired keystore.PublicKeySet, every int) error {
	keys := keystore.PublicKeySet{}
	for k, v := range retired {
		keys[k] = v
	}
	keys.Add(priv.Public().(ed25519.PublicKey))

	anchors, err := VerifyAnchors(c.path, anchorPath, keys)
	if err != nil {
		return fmt.Errorf("compliance: ledger does not match its signed anchors: %w", err)
	}
	a := &anchorer{
		path:       anchorPath,
		keys:       keys,
		priv:       priv,
		kid:        keystore.KeyID(priv.Public().(ed25519.PublicKey)),
		every:      int64(every),
		prevDigest: genesisHash,
	}
	if n := len(anchors); n > 0 {
		a.lastSeq = anchors[n-1].Seq
		a.prevDigest = anchors[n-1].digest()
	}
	c.mu.Lock()
	c.anchor = a
	c.mu.Unlock()
	return nil
}

// Anchor signs the current head if anything was appended since the last
// anchor.
func (c *Chain) Anchor() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.anchorLocked()
}

// AnchorEvery anchors on a timer, for quiet periods with few records.
func (c *Chain) AnchorEvery(d time.Duration) {
	for range time.Tick(d) {
		c.mu.Lock()
		c.tryAnchorLocked()
		c.mu.Unlock()
	}
}

// tryAnchorLocked anchors and logs a failure instead of returning it.
func (c *Chain) tryAnchorLocked() {
	if err := c.anchorLocked(); err != nil {
		slog.Error("nexus.compliance.anchor_failed", "event", "anchor_failed", "error", err.Error())
	}
}

func (c *Chain) anchorLocked() error {
	a := c.anchor
	if a == nil || c.seq == 0 || c.seq == a.lastSeq {
		return nil
	}
	// Never vouch for records that aren't on disk yet.
	if err := c.file.Sync(); err != nil {
		return fmt.Errorf("compliance: cannot sync ledger before anchoring: %w", err)
	}
	an := Anchor{Seq: c.seq, Hash: c.lastHash, Timestamp: time.Now().UTC(), PrevAnchor: a.prevDigest, KID: a.kid}
	an.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(a.priv, an.message()))

	line, err := json.Marshal(an)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(a.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("compliance: cannot open anchors file: %w", err)
	}
	defer f.Close()
	if _, err := f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("compliance: cannot write anchor: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("compliance: cannot sync anchor: %w", err)
	}

	a.lastSeq, a.prevDigest = an.Seq, an.digest()
	// A second copy in the log stream, which usually leaves the box.
	slog.Info("nexus.compliance.anchor", "event", "ledger_anchored", "seq", an.Seq, "head_hash", an.Hash, "kid", an.KID)
	return nil
}

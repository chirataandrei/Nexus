package compliance

// A hash chain alone doesn't stop someone who rewrites the whole file and
// recomputes every hash. So every so often the chain head is signed with
// a separate Ed25519 key and appended to an anchors file (and logged to
// stdout). Records after the last anchor are only covered by the chain.

import (
	"bufio"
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

// ReadAnchors returns no anchors and no error for a missing file.
func ReadAnchors(path string) ([]Anchor, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []Anchor
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var a Anchor
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			return nil, fmt.Errorf("unreadable anchor at line %d: %w", len(out)+1, err)
		}
		out = append(out, a)
	}
	return out, sc.Err()
}

// VerifyAnchors checks each anchor's signature and link to the previous
// one, then that the ledger has the anchored hash at each anchored seq.
func VerifyAnchors(ledgerPath, anchorPath string, keys keystore.PublicKeySet) ([]Anchor, error) {
	anchors, err := ReadAnchors(anchorPath)
	if err != nil {
		return nil, err
	}
	if len(anchors) == 0 {
		return nil, nil
	}

	prev := genesisHash
	var lastSeq int64
	want := make(map[int64]string, len(anchors))
	for i, a := range anchors {
		pub, ok := keys[a.KID]
		if !ok {
			return nil, fmt.Errorf("anchor %d is signed by unknown key %q", i+1, a.KID)
		}
		sig, err := base64.StdEncoding.DecodeString(a.Signature)
		if err != nil || !ed25519.Verify(pub, a.message(), sig) {
			return nil, fmt.Errorf("anchor %d (seq %d) has an invalid signature", i+1, a.Seq)
		}
		if a.PrevAnchor != prev {
			return nil, fmt.Errorf("anchor %d (seq %d) does not link to the previous anchor", i+1, a.Seq)
		}
		if a.Seq <= lastSeq {
			return nil, fmt.Errorf("anchor %d has non-increasing sequence %d", i+1, a.Seq)
		}
		prev, lastSeq = a.digest(), a.Seq
		want[a.Seq] = a.Hash
	}

	f, err := os.Open(ledgerPath)
	if err != nil {
		return nil, fmt.Errorf("anchors exist up to seq %d but the ledger cannot be read: %w", lastSeq, err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	var seq int64
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var rec struct {
			Hash string `json:"hash"`
		}
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return nil, fmt.Errorf("unreadable ledger record at line %d: %w", seq+1, err)
		}
		seq++
		if h, ok := want[seq]; ok {
			if h != rec.Hash {
				return nil, fmt.Errorf("ledger record %d does not match its signed anchor", seq)
			}
			delete(want, seq)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(want) > 0 {
		return nil, fmt.Errorf("ledger has %d records but was anchored up to seq %d (truncated)", seq, lastSeq)
	}
	return anchors, nil
}

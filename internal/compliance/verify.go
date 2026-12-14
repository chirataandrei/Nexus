package compliance

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/http"

	"nexus-gateway/internal/httpjson"
	"nexus-gateway/internal/keystore"
)

// Verify re-checks the whole ledger file and, if anchoring is on, the
// signed anchors. It returns how many records and anchors checked out.
func (c *Chain) Verify() (records int64, anchors int, err error) {
	records, err = VerifyChain(c.path)
	c.mu.Lock()
	a := c.anchor
	c.mu.Unlock()
	if err != nil || a == nil {
		return records, 0, err
	}
	verified, err := VerifyAnchors(c.path, a.path, a.keys)
	return records, len(verified), err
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

// ReadAnchors returns no anchors and no error for a missing file.
func ReadAnchors(path string) ([]Anchor, error) {
	var out []Anchor
	err := readJSONL(path, func(_ int64, a Anchor) error {
		out = append(out, a)
		return nil
	})
	return out, err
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

	var seq int64
	err = readJSONL(ledgerPath, func(n int64, rec struct {
		Hash string `json:"hash"`
	}) error {
		seq = n
		if h, ok := want[n]; ok && h != rec.Hash {
			return fmt.Errorf("ledger record %d does not match its signed anchor", n)
		}
		delete(want, n)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(want) > 0 {
		return nil, fmt.Errorf("ledger has %d records but was anchored up to seq %d (truncated)", seq, lastSeq)
	}
	return anchors, nil
}

// VerifyHandler serves GET /nexus/compliance/verify.
func VerifyHandler(chain *Chain) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !httpjson.RequireMethod(w, r, http.MethodGet) {
			return
		}
		n, anchored, err := chain.Verify()
		if err != nil {
			httpjson.Write(w, http.StatusConflict, map[string]any{"ok": false, "verified_records": n, "error": err.Error()})
			return
		}
		httpjson.Write(w, http.StatusOK, map[string]any{"ok": true, "verified_records": n, "verified_anchors": anchored})
	}
}

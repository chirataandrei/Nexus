package compliance

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Values of Record.Event.
const (
	EventRequestReceived  = "request_received"
	EventResponseReturned = "response_returned"
	EventRequestRejected  = "request_rejected"
	EventAgentSuspended   = "agent_suspended"
	EventAgentResumed     = "agent_resumed"
	EventTokenRevoked     = "token_revoked"
)

// Record is one line of the ledger. Its JSON form is what gets hashed, so
// reordering or renaming fields breaks existing ledgers.
type Record struct {
	Sequence  int64     `json:"seq"`
	Timestamp time.Time `json:"timestamp"`
	Event     string    `json:"event"` // one of the Event constants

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

	// Only set on operator actions.
	Operator         string `json:"operator,omitempty"`
	SuspensionReason string `json:"suspension_reason,omitempty"`

	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// computeHash hashes the record with Hash cleared. PrevHash is included,
// so the hash also depends on the record's position.
func computeHash(rec Record) string {
	rec.Hash = ""
	b, _ := json.Marshal(rec)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReadRecords calls fn for each record of the ledger at path, in order. It
// doesn't check the hashes; see VerifyChain. A missing file has no records.
func ReadRecords(path string, fn func(Record) error) error {
	return readJSONL(path, func(_ int64, rec Record) error { return fn(rec) })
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

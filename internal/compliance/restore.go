package compliance

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"time"
)

// TokenRestorer is implemented by identity.RevocationList.
type TokenRestorer interface {
	RestoreRevoked(jti string, revokedAt time.Time)
}

type RestoreSummary struct {
	Suspended int // agents still suspended after replay
	Revoked   int // token_revoked records replayed
}

// RestoreState replays suspend/resume/revoke records from the ledger so
// the kill switch survives a restart. Call it after OpenChain has
// verified the file.
func RestoreState(path string, susp *SuspensionRegistry, rev TokenRestorer) (RestoreSummary, error) {
	var sum RestoreSummary
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return sum, nil
		}
		return sum, fmt.Errorf("compliance: cannot read ledger to restore state: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		if len(sc.Bytes()) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
			return sum, fmt.Errorf("compliance: unreadable ledger record while restoring state: %w", err)
		}
		switch rec.Event {
		case "agent_suspended":
			if susp != nil && rec.VerifiedAgentID != "" {
				susp.restore(SuspensionRecord{
					AgentID:     rec.VerifiedAgentID,
					Reason:      rec.SuspensionReason,
					Operator:    rec.Operator,
					SuspendedAt: rec.Timestamp,
				})
			}
		case "agent_resumed":
			if susp != nil {
				susp.Resume(rec.VerifiedAgentID)
			}
		case "token_revoked":
			if rev != nil && rec.JTI != "" {
				rev.RestoreRevoked(rec.JTI, rec.Timestamp)
				sum.Revoked++
			}
		}
	}
	if err := sc.Err(); err != nil {
		return sum, fmt.Errorf("compliance: error reading ledger to restore state: %w", err)
	}
	if susp != nil {
		sum.Suspended = len(susp.List())
	}
	return sum, nil
}

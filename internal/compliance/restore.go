package compliance

import (
	"fmt"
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
	err := readJSONL(path, func(_ int64, rec Record) error {
		switch {
		case rec.Event == "agent_suspended" && susp != nil && rec.VerifiedAgentID != "":
			susp.restore(SuspensionRecord{
				AgentID:     rec.VerifiedAgentID,
				Reason:      rec.SuspensionReason,
				Operator:    rec.Operator,
				SuspendedAt: rec.Timestamp,
			})
		case rec.Event == "agent_resumed" && susp != nil:
			susp.Resume(rec.VerifiedAgentID)
		case rec.Event == "token_revoked" && rev != nil && rec.JTI != "":
			rev.RestoreRevoked(rec.JTI, rec.Timestamp)
			sum.Revoked++
		}
		return nil
	})
	if err != nil {
		return sum, fmt.Errorf("compliance: cannot restore state from the ledger: %w", err)
	}
	if susp != nil {
		sum.Suspended = len(susp.List())
	}
	return sum, nil
}

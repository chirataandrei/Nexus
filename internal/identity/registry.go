package identity

// The agent registry (configs/agents.json). In a real SPIFFE setup the
// bootstrap would use platform attestation; here each agent has a
// pre-shared secret, stored hashed.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"time"
)

// MaxTokenTTLCeiling (seconds) is also how long revocations are kept, so
// no token outlives its revocation.
const MaxTokenTTLCeiling = 24 * 60 * 60

type AgentRecord struct {
	AgentID       string   `json:"agent_id"`
	SecretHash    string   `json:"secret_hash"`    // from nexus-agentctl, see secret.go
	AllowedScopes []string `json:"allowed_scopes"` // the most a token can ask for
	MaxTTLSeconds int      `json:"max_ttl_seconds,omitempty"`
}

func (rec AgentRecord) MaxTTL(fallback time.Duration) time.Duration {
	if rec.MaxTTLSeconds > 0 {
		return time.Duration(rec.MaxTTLSeconds) * time.Second
	}
	return fallback
}

func (rec AgentRecord) EnsureScopesAllowed(requested []string) error {
	for _, s := range requested {
		if !slices.Contains(rec.AllowedScopes, s) {
			return fmt.Errorf("identity: scope %q is not allowed for agent %q", s, rec.AgentID)
		}
	}
	return nil
}

type agentsFile struct {
	DefaultMaxTTLSeconds int           `json:"default_max_ttl_seconds,omitempty"`
	Agents               []AgentRecord `json:"agents"`
}

type Registry struct {
	agents        map[string]AgentRecord
	defaultMaxTTL time.Duration
}

// LoadRegistry uses fallbackDefaultMaxTTL when the file has no
// default_max_ttl_seconds.
func LoadRegistry(path string, fallbackDefaultMaxTTL time.Duration) (*Registry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("identity: cannot read agent registry %s: %w", path, err)
	}

	var f agentsFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("identity: invalid JSON in %s: %w", path, err)
	}

	reg := &Registry{
		agents:        make(map[string]AgentRecord, len(f.Agents)),
		defaultMaxTTL: fallbackDefaultMaxTTL,
	}
	if f.DefaultMaxTTLSeconds > 0 {
		reg.defaultMaxTTL = time.Duration(f.DefaultMaxTTLSeconds) * time.Second
	}

	for _, a := range f.Agents {
		if a.AgentID == "" || a.SecretHash == "" {
			return nil, fmt.Errorf("identity: invalid agent (missing agent_id/secret_hash): %+v", a)
		}
		if _, dup := reg.agents[a.AgentID]; dup {
			return nil, fmt.Errorf("identity: duplicate agent_id in registry: %s", a.AgentID)
		}
		if isLegacyHash(a.SecretHash) {
			slog.Warn("nexus.identity.legacy_secret_hash",
				"event", "legacy_secret_hash",
				"agent_id", a.AgentID,
				"hint", "regenerate this entry with nexus-agentctl to upgrade it to PBKDF2",
			)
		}
		if a.MaxTTLSeconds > MaxTokenTTLCeiling {
			return nil, fmt.Errorf("identity: agent %s max_ttl_seconds exceeds %d", a.AgentID, MaxTokenTTLCeiling)
		}
		reg.agents[a.AgentID] = a
	}

	if len(reg.agents) == 0 {
		return nil, fmt.Errorf("identity: agent registry %s is empty", path)
	}
	return reg, nil
}

func (r *Registry) DefaultMaxTTL() time.Duration {
	return r.defaultMaxTTL
}

// Authenticate takes as long for an unknown agent as for a wrong secret,
// so timing doesn't reveal which agents exist.
func (r *Registry) Authenticate(agentID, secret string) (AgentRecord, error) {
	rec, found := r.agents[agentID]
	if !found || rec.SecretHash == "" {
		verifySecret(agentID, secret, dummyHash)
		return AgentRecord{}, fmt.Errorf("identity: authentication failed for agent %q", agentID)
	}
	if !verifySecret(agentID, secret, rec.SecretHash) {
		return AgentRecord{}, fmt.Errorf("identity: authentication failed for agent %q", agentID)
	}
	return rec, nil
}

package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"nexus-gateway/internal/keystore"
)

// Issuer signs JWT-SVIDs for one trust domain.
type Issuer struct {
	priv        ed25519.PrivateKey
	pub         ed25519.PublicKey
	trustDomain string
	defaultTTL  time.Duration
}

// NewIssuer wraps a key loaded with keystore.LoadOrCreate.
func NewIssuer(trustDomain string, defaultTTL time.Duration, priv ed25519.PrivateKey) (*Issuer, error) {
	if trustDomain == "" {
		return nil, fmt.Errorf("identity: trust_domain is required")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("identity: invalid Ed25519 private key")
	}
	if defaultTTL <= 0 {
		defaultTTL = 5 * time.Minute
	}
	return &Issuer{priv: priv, pub: priv.Public().(ed25519.PublicKey), trustDomain: trustDomain, defaultTTL: defaultTTL}, nil
}

func (iss *Issuer) KeyID() string                { return keystore.KeyID(iss.pub) }
func (iss *Issuer) PublicKey() ed25519.PublicKey { return iss.pub }

// IssueSVID signs a token with exactly the given scopes. Checking them
// against the agent's allowed scopes is the caller's job.
func (iss *Issuer) IssueSVID(agentID, taskID string, scopes []string, ttl time.Duration) (string, Claims, error) {
	if agentID == "" || taskID == "" {
		return "", Claims{}, fmt.Errorf("identity: agent_id and task_id are required")
	}
	if ttl <= 0 {
		ttl = iss.defaultTTL
	}

	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", Claims{}, fmt.Errorf("identity: cannot generate jti: %w", err)
	}

	now := time.Now().UTC()
	claims := Claims{
		Issuer:    "nexus-trust-protocol",
		Subject:   fmt.Sprintf("spiffe://%s/agent/%s/task/%s", iss.trustDomain, agentID, taskID),
		ExpiresAt: now.Add(ttl).Unix(),
		IssuedAt:  now.Unix(),
		NotBefore: now.Unix(),
		JTI:       hex.EncodeToString(jti),
		AgentID:   agentID,
		TaskID:    taskID,
		Scopes:    scopes,
	}

	token, err := Sign(iss.priv, claims)
	if err != nil {
		return "", Claims{}, err
	}
	return token, claims, nil
}

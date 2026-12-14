package identity

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"nexus-gateway/internal/keystore"
	"nexus-gateway/internal/parser"
)

// SuspensionChecker is implemented by control.SuspensionRegistry.
type SuspensionChecker interface {
	IsSuspended(agentID string) (suspended bool, reason string)
}

type NoopSuspensionChecker struct{}

func (NoopSuspensionChecker) IsSuspended(string) (bool, string) { return false, "" }

// SPIFFEValidator is the proxy.Validator used by the gateway.
type SPIFFEValidator struct {
	pub         ed25519.PublicKey
	keys        keystore.PublicKeySet
	revoked     *RevocationList
	trustDomain string
	suspension  SuspensionChecker
}

// NewSPIFFEValidator accepts tokens signed by pub for trustDomain.
// suspension may be nil.
func NewSPIFFEValidator(pub ed25519.PublicKey, trustDomain string, suspension SuspensionChecker) *SPIFFEValidator {
	if suspension == nil {
		suspension = NoopSuspensionChecker{}
	}
	keys := keystore.PublicKeySet{}
	keys.Add(pub)
	return &SPIFFEValidator{pub: pub, keys: keys, trustDomain: trustDomain, suspension: suspension}
}

// WithRetiredKeys keeps accepting tokens signed by rotated-out keys.
func (v *SPIFFEValidator) WithRetiredKeys(keys keystore.PublicKeySet) *SPIFFEValidator {
	for kid, k := range keys {
		v.keys[kid] = k
	}
	return v
}

func (v *SPIFFEValidator) WithRevocations(r *RevocationList) *SPIFFEValidator {
	v.revoked = r
	return v
}

// Validate checks the bearer token. It fills the Verified* fields of meta
// once the token is known to be genuine, even if the request is then
// refused: they say who is asking, not that they may.
func (v *SPIFFEValidator) Validate(_ context.Context, meta *parser.RequestMeta, r *http.Request) error {
	token, err := bearerToken(r)
	if err != nil {
		return err
	}

	// kid only picks the key; the signature still has to verify. No kid
	// means the current key, an unknown kid is rejected.
	pub := v.pub
	if kid := TokenKeyID(token); kid != "" {
		var ok bool
		if pub, ok = v.keys[kid]; !ok {
			return fmt.Errorf("identity: token signed by unknown key %q", kid)
		}
	}
	claims, err := Verify(pub, token)
	if err != nil {
		return err
	}

	if !strings.HasPrefix(claims.Subject, "spiffe://"+v.trustDomain+"/agent/") {
		return fmt.Errorf("identity: token issued for another trust domain: %s", claims.Subject)
	}

	// From here on we know who is asking, so a refusal is audited under
	// their name.
	meta.SPIFFEID = claims.Subject
	meta.VerifiedAgentID = claims.AgentID
	meta.VerifiedTaskID = claims.TaskID
	meta.VerifiedScopes = claims.Scopes
	meta.VerifiedJTI = claims.JTI

	if v.revoked != nil && v.revoked.IsRevoked(claims.JTI) {
		return fmt.Errorf("identity: token %s has been revoked", claims.JTI)
	}
	if suspended, reason := v.suspension.IsSuspended(claims.AgentID); suspended {
		return fmt.Errorf("identity: agent %q is suspended (%s)", claims.AgentID, reason)
	}
	if meta.RequiredScope != "" && !slices.Contains(claims.Scopes, meta.RequiredScope) {
		return fmt.Errorf("identity: route requires scope %q, token has %v", meta.RequiredScope, claims.Scopes)
	}
	return nil
}

func bearerToken(r *http.Request) (string, error) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", errors.New("identity: no Authorization header")
	}
	token, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		return "", errors.New(`identity: expected "Authorization: Bearer <token>"`)
	}
	if token = strings.TrimSpace(token); token == "" {
		return "", errors.New("identity: empty bearer token")
	}
	return token, nil
}

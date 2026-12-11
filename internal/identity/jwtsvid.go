// Package identity issues and checks agent identities: short-lived,
// Ed25519-signed JWT-SVIDs (after SPIFFE/WIMSE) in place of static API
// keys. The JWT code is hand-rolled to stay on the standard library.
package identity

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"nexus-gateway/internal/keystore"
)

const (
	Algorithm = "EdDSA"
	TokenType = "JWT-SVID"
)

type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"` // keystore.KeyID of the signing key
}

type Claims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"` // SPIFFE ID: spiffe://<trust-domain>/agent/<agent-id>/task/<task-id>
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	NotBefore int64  `json:"nbf"`
	JTI       string `json:"jti"`

	AgentID string   `json:"nexus_agent_id"`
	TaskID  string   `json:"nexus_task_id"`
	Scopes  []string `json:"nexus_scopes"`
}

func Sign(priv ed25519.PrivateKey, claims Claims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("jwtsvid: invalid Ed25519 private key")
	}

	headerJSON, err := json.Marshal(header{Alg: Algorithm, Typ: TokenType, Kid: keystore.KeyID(priv.Public().(ed25519.PublicKey))})
	if err != nil {
		return "", fmt.Errorf("jwtsvid: cannot serialize header: %w", err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("jwtsvid: cannot serialize claims: %w", err)
	}

	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := headerB64 + "." + claimsB64

	signature := ed25519.Sign(priv, []byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(signature)

	return signingInput + "." + sigB64, nil
}

// TokenKeyID reads the kid from an unverified token. It only picks which
// key to verify with.
func TokenKeyID(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ""
	}
	var h header
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return h.Kid
}

// Verify checks the signature, exp and nbf. Trust domain and scopes are
// left to SPIFFEValidator.
func Verify(pub ed25519.PublicKey, token string) (Claims, error) {
	var claims Claims

	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, errors.New("jwtsvid: invalid token format (expected header.claims.signature)")
	}
	headerB64, claimsB64, sigB64 := parts[0], parts[1], parts[2]

	headerJSON, err := base64.RawURLEncoding.DecodeString(headerB64)
	if err != nil {
		return claims, fmt.Errorf("jwtsvid: invalid base64 header: %w", err)
	}
	var hdr header
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return claims, fmt.Errorf("jwtsvid: invalid JSON header: %w", err)
	}
	if hdr.Alg != Algorithm {
		return claims, fmt.Errorf("jwtsvid: unknown or disallowed algorithm: %q", hdr.Alg)
	}

	signature, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return claims, fmt.Errorf("jwtsvid: invalid base64 signature: %w", err)
	}
	signingInput := headerB64 + "." + claimsB64
	if !ed25519.Verify(pub, []byte(signingInput), signature) {
		return claims, errors.New("jwtsvid: invalid signature")
	}

	claimsJSON, err := base64.RawURLEncoding.DecodeString(claimsB64)
	if err != nil {
		return claims, fmt.Errorf("jwtsvid: invalid base64 claims: %w", err)
	}
	if err := json.Unmarshal(claimsJSON, &claims); err != nil {
		return claims, fmt.Errorf("jwtsvid: invalid JSON claims: %w", err)
	}

	now := time.Now().Unix()
	if claims.ExpiresAt != 0 && now >= claims.ExpiresAt {
		return claims, errors.New("jwtsvid: token expired")
	}
	if claims.NotBefore != 0 && now < claims.NotBefore {
		return claims, errors.New("jwtsvid: token not yet valid (nbf is in the future)")
	}

	return claims, nil
}

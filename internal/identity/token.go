// Package identity issues and checks agent identities: short-lived,
// Ed25519-signed JWTs in place of static API keys. The subject is a SPIFFE
// ID, but these are not standard JWT-SVIDs: those need an aud claim and
// don't allow EdDSA. Only this gateway issues and accepts them. The JWT
// code is hand-rolled to stay on the standard library.
//
// An agent proves who it is once, in token_handler.go (registry.go,
// secret.go and ratelimit.go behind it), and gets a token from issuer.go.
// validator.go then checks that token on every request, along with
// revocation.go. token.go is the token format.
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
	TokenType = "JWT"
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
		return "", errors.New("token: invalid Ed25519 private key")
	}
	h, err := encodePart(header{Alg: Algorithm, Typ: TokenType, Kid: keystore.KeyID(priv.Public().(ed25519.PublicKey))})
	if err != nil {
		return "", err
	}
	c, err := encodePart(claims)
	if err != nil {
		return "", err
	}
	signingInput := h + "." + c
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(signingInput))), nil
}

// TokenKeyID reads the kid from an unverified token. It only picks which
// key to verify with.
func TokenKeyID(token string) string {
	var h header
	head, _, _ := strings.Cut(token, ".")
	_ = decodePart(head, &h)
	return h.Kid
}

// Verify checks the signature, exp and nbf. Trust domain and scopes are
// left to SPIFFEValidator.
func Verify(pub ed25519.PublicKey, token string) (Claims, error) {
	var claims Claims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims, errors.New("token: invalid token format (expected header.claims.signature)")
	}

	var hdr header
	if err := decodePart(parts[0], &hdr); err != nil {
		return claims, fmt.Errorf("token: invalid header: %w", err)
	}
	if hdr.Alg != Algorithm {
		return claims, fmt.Errorf("token: unknown or disallowed algorithm: %q", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return claims, errors.New("token: invalid signature")
	}
	if err := decodePart(parts[1], &claims); err != nil {
		return claims, fmt.Errorf("token: invalid claims: %w", err)
	}

	now := time.Now().Unix()
	if claims.ExpiresAt != 0 && now >= claims.ExpiresAt {
		return claims, errors.New("token: token expired")
	}
	if claims.NotBefore != 0 && now < claims.NotBefore {
		return claims, errors.New("token: token not yet valid (nbf is in the future)")
	}
	return claims, nil
}

func encodePart(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func decodePart(s string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

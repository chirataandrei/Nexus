package identity

// Bootstrap secrets are stored as "pbkdf2-sha256$<iter>$<salt>$<hash>"
// (base64url, no padding). PBKDF2 is written out here because x/crypto
// would be the project's only dependency. The old bare hex
// sha256("<agent_id>:<secret>") format still loads, with a warning.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	secretHashPrefix = "pbkdf2-sha256$"
	saltBytes        = 16
	hashBytes        = 32
	// Caps the work an edited agents.json can force per login attempt.
	maxHashIterations = 10_000_000
)

// 600k is OWASP's figure for PBKDF2-HMAC-SHA256. Tests lower it.
var hashIterations = 600_000

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	var out []byte
	for block := 1; len(out) < keyLen; block++ {
		prf.Reset()
		prf.Write(salt)
		var idx [4]byte
		binary.BigEndian.PutUint32(idx[:], uint32(block))
		prf.Write(idx[:])
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for i := 1; i < iter; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// HashSecret mixes the agent ID into the password so a hash can't be
// copied to another agent's entry.
func HashSecret(agentID, secret string) string {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		panic("identity: crypto/rand failed: " + err.Error())
	}
	return encodeHash(hashIterations, salt, pbkdf2SHA256([]byte(agentID+":"+secret), salt, hashIterations, hashBytes))
}

func encodeHash(iter int, salt, sum []byte) string {
	return secretHashPrefix + strconv.Itoa(iter) + "$" +
		base64.RawURLEncoding.EncodeToString(salt) + "$" +
		base64.RawURLEncoding.EncodeToString(sum)
}

func legacyHashSecret(agentID, secret string) string {
	sum := sha256.Sum256([]byte(agentID + ":" + secret))
	return hex.EncodeToString(sum[:])
}

func isLegacyHash(stored string) bool { return !strings.HasPrefix(stored, secretHashPrefix) }

func verifySecret(agentID, secret, stored string) bool {
	if isLegacyHash(stored) {
		return subtle.ConstantTimeCompare([]byte(legacyHashSecret(agentID, secret)), []byte(stored)) == 1
	}
	iter, salt, want, err := decodeHash(stored)
	if err != nil {
		return false
	}
	got := pbkdf2SHA256([]byte(agentID+":"+secret), salt, iter, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func decodeHash(stored string) (iter int, salt, sum []byte, err error) {
	parts := strings.Split(strings.TrimPrefix(stored, secretHashPrefix), "$")
	if len(parts) != 3 {
		return 0, nil, nil, errors.New("malformed secret hash")
	}
	iter, err = strconv.Atoi(parts[0])
	if err != nil || iter < 1 || iter > maxHashIterations {
		return 0, nil, nil, fmt.Errorf("invalid iteration count %q", parts[0])
	}
	if salt, err = base64.RawURLEncoding.DecodeString(parts[1]); err != nil || len(salt) == 0 {
		return 0, nil, nil, errors.New("invalid salt")
	}
	if sum, err = base64.RawURLEncoding.DecodeString(parts[2]); err != nil || len(sum) == 0 {
		return 0, nil, nil, errors.New("invalid hash")
	}
	return iter, salt, sum, nil
}

// dummyHash is checked for unknown agents (see Registry.Authenticate).
var dummyHash = HashSecret("nexus-dummy-agent", "nexus-dummy-secret")

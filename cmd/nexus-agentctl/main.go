// Command nexus-agentctl prints entries for configs/agents.json, admin
// tokens and public keys. It never writes a secret to disk.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"nexus-gateway/internal/admin"
	"nexus-gateway/internal/identity"
	"nexus-gateway/internal/keystore"
)

func main() {
	agentID := flag.String("agent-id", "", "the agent's ID (required)")
	secret := flag.String("secret", "", "the agent's bootstrap secret; only used to compute the hash")
	scopes := flag.String("scopes", "", "comma-separated list of allowed scopes, e.g.: llm:openai:invoke,tools:internal:invoke")
	maxTTL := flag.Int("max-ttl-seconds", 0, "optional max TTL for this agent's tokens (0 = use the registry's default_max_ttl_seconds)")
	genAdmin := flag.Bool("gen-admin-token", false, "generate an admin token and print it with its admin_token_sha256 for config.json")
	genSecret := flag.Bool("gen-secret", false, "generate a random bootstrap secret for the agent (printed once to stderr)")
	showPub := flag.String("show-pubkey", "", "print kid and public key of a key file, for the retired-keys file when rotating")
	flag.Parse()

	var err error
	switch {
	case *genAdmin:
		err = printAdminToken()
	case *showPub != "":
		err = printPublicKey(*showPub)
	case *agentID == "" || (*secret == "" && !*genSecret):
		fmt.Fprintln(os.Stderr, "error: --agent-id and --secret (or --gen-secret) are required")
		flag.Usage()
		os.Exit(1)
	default:
		err = printAgent(*agentID, *secret, *scopes, *maxTTL)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func printAdminToken() error {
	tok, err := admin.GenerateToken()
	if err != nil {
		return err
	}
	fmt.Printf("admin token (keep secret, shown once): %s\n\"admin_token_sha256\": \"%s\"\n", tok, admin.HashToken(tok))
	return nil
}

func printPublicKey(path string) error {
	priv, err := keystore.Load(path)
	if err != nil {
		return err
	}
	pub := priv.Public().(ed25519.PublicKey)
	fmt.Printf("{\"%s\": \"%s\"}\n", keystore.KeyID(pub), keystore.EncodePublic(pub))
	return nil
}

// printAgent prints the agents.json entry on stdout and everything else on
// stderr. An empty secret means "generate one".
func printAgent(agentID, secret, scopes string, maxTTLSeconds int) error {
	if secret == "" {
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		secret = hex.EncodeToString(b)
		fmt.Fprintf(os.Stderr, "generated secret (shown once, give it to the agent): %s\n", secret)
	}

	var scopeList []string
	for _, s := range strings.Split(scopes, ",") {
		if s = strings.TrimSpace(s); s != "" {
			scopeList = append(scopeList, s)
		}
	}
	out, err := json.MarshalIndent(identity.AgentRecord{
		AgentID:       agentID,
		SecretHash:    identity.HashSecret(agentID, secret),
		AllowedScopes: scopeList,
		MaxTTLSeconds: maxTTLSeconds,
	}, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println("// Add this entry to the \"agents\" list in configs/agents.json:")
	fmt.Println(string(out))
	fmt.Fprintln(os.Stderr, "\nThe secret itself isn't saved anywhere. Hand it to the agent over a secure channel.")
	return nil
}

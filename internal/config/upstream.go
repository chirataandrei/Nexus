package config

import (
	"fmt"
	"os"
	"strings"
)

// Upstream is a destination the gateway routes to by path prefix.
type Upstream struct {
	Name        string `json:"name"`
	PathPrefix  string `json:"path_prefix"`
	TargetURL   string `json:"target_url"`
	StripPrefix bool   `json:"strip_prefix"`
	// RequiredScope, if set, must be present in the caller's token.
	RequiredScope string `json:"required_scope,omitempty"`
	// PricePerThousandTokensUSD is used by FinOps to price the "usage"
	// reported by the upstream. 0 means the upstream isn't billed.
	PricePerThousandTokensUSD float64 `json:"price_per_1k_tokens_usd,omitempty"`
	// ToolScopes maps an MCP tool name to the scope it requires. For a
	// tools/call on a listed tool it replaces RequiredScope. If it's set,
	// calls to any other tool are refused.
	ToolScopes map[string]string `json:"tool_scopes,omitempty"`
	// APIKeyEnv names the environment variable with the upstream's real API
	// key. The gateway adds the key to forwarded requests; agents never see
	// it. Empty means the upstream gets no credentials.
	APIKeyEnv string `json:"api_key_env,omitempty"`
	// APIKeyHeader is the header the key goes in. The default,
	// "Authorization", sends "Bearer <key>"; any other header gets the bare
	// key (e.g. "x-api-key" for Anthropic).
	APIKeyHeader string `json:"api_key_header,omitempty"`
}

// Credential returns the header and value that authenticate the gateway to
// the upstream, or empty strings if it has no api_key_env.
func (u Upstream) Credential() (header, value string, err error) {
	if u.APIKeyEnv == "" {
		return "", "", nil
	}
	key := strings.TrimSpace(os.Getenv(u.APIKeyEnv))
	if key == "" {
		return "", "", fmt.Errorf("config: upstream %q needs its API key in the environment variable %s, which is not set", u.Name, u.APIKeyEnv)
	}
	if u.APIKeyHeader == "" || strings.EqualFold(u.APIKeyHeader, "Authorization") {
		return "Authorization", "Bearer " + key, nil
	}
	return u.APIKeyHeader, key, nil
}

func (u Upstream) validate() error {
	if u.Name == "" || u.PathPrefix == "" || u.TargetURL == "" {
		return fmt.Errorf("config: upstream is missing name, path_prefix or target_url: %+v", u)
	}
	if u.APIKeyHeader != "" && u.APIKeyEnv == "" {
		return fmt.Errorf("config: upstream %q sets api_key_header without api_key_env", u.Name)
	}
	return nil
}

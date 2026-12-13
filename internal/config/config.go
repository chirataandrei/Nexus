// Package config loads the gateway's JSON configuration.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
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
	// tools/call on a listed tool it replaces RequiredScope.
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

type Config struct {
	ListenAddr               string     `json:"listen_addr"`
	Upstreams                []Upstream `json:"upstreams"`
	MaxBodyBytes             int64      `json:"max_body_bytes"`
	ReadHeaderTimeoutSeconds int        `json:"read_header_timeout_seconds"`
	ShutdownTimeoutSeconds   int        `json:"shutdown_timeout_seconds"`

	// Identity.
	TrustDomain             string `json:"trust_domain"`
	AgentsFile              string `json:"agents_file"`
	DefaultTokenTTLSeconds  int    `json:"default_token_ttl_seconds,omitempty"`
	MaxTokenTTLSeconds      int    `json:"max_token_ttl_seconds,omitempty"`
	IdentityKeyFile         string `json:"identity_key_file"`
	IdentityRetiredKeysFile string `json:"identity_retired_keys_file,omitempty"`
	// Brute-force limits on the token endpoint; 0 means the default.
	TokenMaxFailuresPerIP     int `json:"token_max_failures_per_ip,omitempty"`
	TokenMaxFailuresPerAgent  int `json:"token_max_failures_per_agent,omitempty"`
	TokenFailureWindowSeconds int `json:"token_failure_window_seconds,omitempty"`

	// AdminTokenSHA256 is the hex SHA-256 of the operator token
	// (nexus-agentctl -gen-admin-token).
	AdminTokenSHA256 string `json:"admin_token_sha256"`

	FinOpsPoliciesFile string `json:"finops_policies_file"`
	// PublicUsageEndpoint lets GET /nexus/finops/usage through without the
	// admin token. Off by default: it shows per-agent spend and task IDs.
	PublicUsageEndpoint bool `json:"public_usage_endpoint,omitempty"`

	// Compliance ledger.
	ComplianceLedgerFile      string `json:"compliance_ledger_file"`
	ComplianceRetentionMonths int    `json:"compliance_retention_months"`
	// ComplianceFailClosed refuses requests whose audit record can't be
	// written. Nil means true; it's a pointer to tell unset from false.
	ComplianceFailClosed *bool `json:"compliance_fail_closed,omitempty"`
	// Anchoring is disabled when ComplianceAnchorFile is empty. Keep that
	// file on a different volume from the ledger.
	ComplianceAnchorFile            string `json:"compliance_anchor_file,omitempty"`
	ComplianceAnchorKeyFile         string `json:"compliance_anchor_key_file,omitempty"`
	ComplianceAnchorRetiredKeysFile string `json:"compliance_anchor_retired_keys_file,omitempty"`
	ComplianceAnchorEveryRecords    int    `json:"compliance_anchor_every_records,omitempty"`
	ComplianceAnchorIntervalSeconds int    `json:"compliance_anchor_interval_seconds,omitempty"`
	// MaxPromptExcerptBytes caps the readable prompt excerpt stored in the
	// ledger (the digest always covers the whole body). 0 means 4096.
	MaxPromptExcerptBytes int `json:"max_prompt_excerpt_bytes,omitempty"`
}

func seconds(n int, def time.Duration) time.Duration {
	if n <= 0 {
		return def
	}
	return time.Duration(n) * time.Second
}

func (c Config) FailClosed() bool {
	return c.ComplianceFailClosed == nil || *c.ComplianceFailClosed
}

func (c Config) ReadHeaderTimeout() time.Duration {
	return seconds(c.ReadHeaderTimeoutSeconds, 5*time.Second)
}

func (c Config) ShutdownTimeout() time.Duration {
	return seconds(c.ShutdownTimeoutSeconds, 10*time.Second)
}

func (c Config) DefaultTokenTTL() time.Duration {
	return seconds(c.DefaultTokenTTLSeconds, 5*time.Minute)
}

// MaxTokenTTL is the fallback for agents without their own max_ttl_seconds.
func (c Config) MaxTokenTTL() time.Duration {
	return seconds(c.MaxTokenTTLSeconds, c.DefaultTokenTTL())
}

func (c Config) AnchorEvery() int {
	if c.ComplianceAnchorEveryRecords <= 0 {
		return 100
	}
	return c.ComplianceAnchorEveryRecords
}

func (c Config) AnchorInterval() time.Duration {
	return seconds(c.ComplianceAnchorIntervalSeconds, time.Minute)
}

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config: cannot read %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("config: invalid JSON in %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c Config) Validate() error {
	switch {
	case c.ListenAddr == "":
		return fmt.Errorf("config: listen_addr is required")
	case len(c.Upstreams) == 0:
		return fmt.Errorf("config: at least one upstream is required")
	case c.TrustDomain == "":
		return fmt.Errorf("config: trust_domain is required")
	case c.AgentsFile == "":
		return fmt.Errorf("config: agents_file is required")
	case c.IdentityKeyFile == "":
		return fmt.Errorf("config: identity_key_file is required")
	case len(c.AdminTokenSHA256) != 64:
		return fmt.Errorf("config: admin_token_sha256 is required (64 hex chars; generate with nexus-agentctl -gen-admin-token)")
	case c.MaxTokenTTLSeconds > 24*60*60 || c.DefaultTokenTTLSeconds > 24*60*60:
		// The revocation list only remembers tokens for 24h.
		return fmt.Errorf("config: token TTLs cannot exceed 24h")
	case c.ComplianceAnchorFile != "" && c.ComplianceAnchorKeyFile == "":
		return fmt.Errorf("config: compliance_anchor_key_file is required when compliance_anchor_file is set")
	case c.FinOpsPoliciesFile == "":
		return fmt.Errorf("config: finops_policies_file is required")
	case c.ComplianceLedgerFile == "":
		return fmt.Errorf("config: compliance_ledger_file is required")
	case c.ComplianceRetentionMonths < 6:
		// EU AI Act, Article 12.
		return fmt.Errorf("config: compliance_retention_months must be at least 6, got %d", c.ComplianceRetentionMonths)
	}
	seen := make(map[string]bool, len(c.Upstreams))
	for _, u := range c.Upstreams {
		if u.Name == "" || u.PathPrefix == "" || u.TargetURL == "" {
			return fmt.Errorf("config: upstream is missing name, path_prefix or target_url: %+v", u)
		}
		if u.APIKeyHeader != "" && u.APIKeyEnv == "" {
			return fmt.Errorf("config: upstream %q sets api_key_header without api_key_env", u.Name)
		}
		if seen[u.PathPrefix] {
			return fmt.Errorf("config: duplicate path_prefix: %s", u.PathPrefix)
		}
		seen[u.PathPrefix] = true
	}
	return nil
}

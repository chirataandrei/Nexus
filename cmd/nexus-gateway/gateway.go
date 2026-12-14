package main

import (
	"crypto/ed25519"
	"fmt"
	"log"
	"time"

	"nexus-gateway/internal/audit"
	"nexus-gateway/internal/compliance"
	"nexus-gateway/internal/config"
	"nexus-gateway/internal/control"
	"nexus-gateway/internal/finops"
	"nexus-gateway/internal/identity"
	"nexus-gateway/internal/keystore"
	"nexus-gateway/internal/proxy"
)

// gateway holds every part the endpoints need.
type gateway struct {
	cfg *config.Config

	// Audit ledger and kill switch.
	chain       *compliance.Chain
	suspensions *control.SuspensionRegistry
	revocations *identity.RevocationList

	// Identity.
	agents    *identity.Registry
	issuer    *identity.Issuer
	validator *identity.SPIFFEValidator

	// Budgets.
	policies *finops.PolicyRegistry
	spend    *finops.Tracker

	proxy *proxy.Server
}

// newGateway builds the gateway, or fails if anything it depends on is
// missing or was tampered with. The order matters: the ledger is verified
// before state is restored from it.
func newGateway(cfg *config.Config) (*gateway, error) {
	gw := &gateway{cfg: cfg}
	for _, step := range []func() error{gw.openLedger, gw.loadIdentity, gw.restoreKillSwitch, gw.loadBudgets, gw.buildProxy} {
		if err := step(); err != nil {
			return nil, err
		}
	}
	return gw, nil
}

// close signs the end of the ledger and closes it.
func (gw *gateway) close() { _ = gw.chain.Close() }

func (gw *gateway) openLedger() error {
	cfg := gw.cfg
	// OpenChain verifies the whole ledger first and fails if it was edited.
	chain, err := compliance.OpenChain(cfg.ComplianceLedgerFile, cfg.ComplianceRetentionMonths)
	if err != nil {
		return fmt.Errorf("the compliance chain is unavailable or corrupted: %w", err)
	}
	gw.chain = chain

	// Anchors catch a rewrite of the whole file, which the hash chain alone
	// can't.
	if cfg.ComplianceAnchorFile == "" {
		return nil
	}
	priv, err := loadKey("anchor", cfg.ComplianceAnchorKeyFile)
	if err != nil {
		return err
	}
	retired, err := keystore.LoadPublicKeys(cfg.ComplianceAnchorRetiredKeysFile)
	if err != nil {
		return err
	}
	if err := chain.EnableAnchoring(cfg.ComplianceAnchorFile, priv, retired, cfg.AnchorEvery()); err != nil {
		return err
	}
	go chain.AnchorEvery(cfg.AnchorInterval())
	return nil
}

func (gw *gateway) loadIdentity() error {
	cfg := gw.cfg
	var err error
	if gw.agents, err = identity.LoadRegistry(cfg.AgentsFile, cfg.MaxTokenTTL()); err != nil {
		return fmt.Errorf("cannot load agent registry: %w", err)
	}
	priv, err := loadKey("identity", cfg.IdentityKeyFile)
	if err != nil {
		return err
	}
	if gw.issuer, err = identity.NewIssuer(cfg.TrustDomain, cfg.DefaultTokenTTL(), priv); err != nil {
		return fmt.Errorf("cannot initialize identity authority: %w", err)
	}
	retired, err := keystore.LoadPublicKeys(cfg.IdentityRetiredKeysFile)
	if err != nil {
		return err
	}
	gw.suspensions = control.NewSuspensionRegistry()
	gw.revocations = identity.NewRevocationList()
	gw.validator = identity.NewSPIFFEValidator(gw.issuer.PublicKey(), cfg.TrustDomain, gw.suspensions).
		WithRetiredKeys(retired).
		WithRevocations(gw.revocations)
	return nil
}

// restoreKillSwitch replays suspensions and revocations from the ledger so
// they survive a restart.
func (gw *gateway) restoreKillSwitch() error {
	restored, err := control.RestoreState(gw.cfg.ComplianceLedgerFile, gw.suspensions, gw.revocations)
	if err != nil {
		return fmt.Errorf("cannot restore security state from the ledger: %w", err)
	}
	if restored.Suspended > 0 || restored.Revoked > 0 {
		log.Printf("nexus-gateway: restored from ledger: %d suspended agent(s), %d revocation record(s)", restored.Suspended, restored.Revoked)
	}
	return nil
}

func (gw *gateway) loadBudgets() error {
	var err error
	if gw.policies, err = finops.LoadPolicyRegistry(gw.cfg.FinOpsPoliciesFile); err != nil {
		return fmt.Errorf("cannot load FinOps policies: %w", err)
	}
	if gw.policies.Defaults().MaxCostPerRequestUSD <= 0 {
		log.Printf("nexus-gateway: default_max_cost_per_request_usd is not set; reserving min(budget, $%.2f) per request so bursts cannot overshoot budgets; set it to your real worst-case cost to allow more requests in flight", finops.FallbackMaxCostPerRequestUSD)
	}
	gw.spend = finops.NewTracker()
	return nil
}

func (gw *gateway) buildProxy() error {
	// Response records in the ledger carry the agent's spend for today.
	ledger := compliance.NewSink(gw.chain, gw.spend.Spent, gw.cfg.MaxPromptExcerptBytes)
	ledger.SetFailClosed(gw.cfg.FailClosed())
	if !gw.cfg.FailClosed() {
		log.Printf("nexus-gateway: WARNING compliance_fail_closed is false: requests are forwarded even if their audit record cannot be written")
	}

	var err error
	gw.proxy, err = proxy.NewServer(gw.cfg,
		gw.validator,
		finops.NewEnforcer(gw.policies, gw.spend),
		finops.NewRecorder(gw.spend),
		audit.Fanout(audit.NewStdout(), ledger),
	)
	if err != nil {
		return fmt.Errorf("cannot build the gateway: %w", err)
	}
	return nil
}

func (gw *gateway) tokenLimits() identity.TokenLimits {
	return identity.NewTokenLimits(gw.cfg.TokenMaxFailuresPerIP, gw.cfg.TokenMaxFailuresPerAgent,
		time.Duration(gw.cfg.TokenFailureWindowSeconds)*time.Second)
}

// loadKey reads a signing key, creating it on the first start. name is
// only used in messages.
func loadKey(name, path string) (ed25519.PrivateKey, error) {
	priv, created, err := keystore.LoadOrCreate(path)
	if err != nil {
		return nil, fmt.Errorf("%s key: %w", name, err)
	}
	if created {
		log.Printf("nexus-gateway: generated a new %s key at %s (kid %s)", name, path, keystore.KeyID(priv.Public().(ed25519.PublicKey)))
	}
	return priv, nil
}

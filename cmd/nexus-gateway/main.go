// Command nexus-gateway runs the gateway between AI agents and their
// upstreams (LLM APIs, internal services).
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nexus-gateway/internal/admin"
	"nexus-gateway/internal/compliance"
	"nexus-gateway/internal/config"
	"nexus-gateway/internal/finops"
	"nexus-gateway/internal/identity"
	"nexus-gateway/internal/keystore"
	"nexus-gateway/internal/logging"
	"nexus-gateway/internal/proxy"
)

func main() {
	configPath := flag.String("config", "configs/config.json", "path to the JSON configuration file")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("nexus-gateway: invalid configuration: %v", err)
	}

	// OpenChain verifies the whole ledger first and fails if it was edited.
	chain, err := compliance.OpenChain(cfg.ComplianceLedgerFile, cfg.ComplianceRetentionMonths)
	if err != nil {
		log.Fatalf("nexus-gateway: the compliance chain is unavailable or corrupted: %v", err)
	}
	defer chain.Close()

	// Anchors catch a rewrite of the whole file, which the hash chain alone
	// can't.
	var anchorKeys keystore.PublicKeySet
	if cfg.ComplianceAnchorFile != "" {
		anchorPriv, created, err := keystore.LoadOrCreate(cfg.ComplianceAnchorKeyFile)
		if err != nil {
			log.Fatalf("nexus-gateway: anchor key: %v", err)
		}
		if created {
			log.Printf("nexus-gateway: generated a new anchor key at %s (kid %s)", cfg.ComplianceAnchorKeyFile, keystore.KeyID(anchorPriv.Public().(ed25519.PublicKey)))
		}
		retired, err := keystore.LoadPublicKeys(cfg.ComplianceAnchorRetiredKeysFile)
		if err != nil {
			log.Fatalf("nexus-gateway: %v", err)
		}
		anchorKeys = keystore.PublicKeySet{}
		anchorKeys.Add(anchorPriv.Public().(ed25519.PublicKey))
		for k, v := range retired {
			anchorKeys[k] = v
		}
		if err := chain.EnableAnchoring(cfg.ComplianceAnchorFile, anchorPriv, retired, cfg.AnchorEvery()); err != nil {
			log.Fatalf("nexus-gateway: %v", err)
		}
		go func() {
			for range time.Tick(cfg.AnchorInterval()) {
				if err := chain.Anchor(); err != nil {
					slog.Error("nexus.compliance.anchor_failed", "event", "anchor_failed", "error", err.Error())
				}
			}
		}()
	}

	suspensionRegistry := compliance.NewSuspensionRegistry()

	agentsRegistry, err := identity.LoadRegistry(cfg.AgentsFile, cfg.MaxTokenTTL())
	if err != nil {
		log.Fatalf("nexus-gateway: cannot load agent registry: %v", err)
	}
	identityPriv, created, err := keystore.LoadOrCreate(cfg.IdentityKeyFile)
	if err != nil {
		log.Fatalf("nexus-gateway: identity key: %v", err)
	}
	issuer, err := identity.NewIssuer(cfg.TrustDomain, cfg.DefaultTokenTTL(), identityPriv)
	if err != nil {
		log.Fatalf("nexus-gateway: cannot initialize identity authority: %v", err)
	}
	if created {
		log.Printf("nexus-gateway: generated a new identity key at %s (kid %s)", cfg.IdentityKeyFile, issuer.KeyID())
	}
	retiredIdentityKeys, err := keystore.LoadPublicKeys(cfg.IdentityRetiredKeysFile)
	if err != nil {
		log.Fatalf("nexus-gateway: %v", err)
	}
	revocations := identity.NewRevocationList()
	// Replay suspensions and revocations so they survive a restart.
	restored, err := compliance.RestoreState(cfg.ComplianceLedgerFile, suspensionRegistry, revocations)
	if err != nil {
		log.Fatalf("nexus-gateway: cannot restore security state from the ledger: %v", err)
	}
	if restored.Suspended > 0 || restored.Revoked > 0 {
		log.Printf("nexus-gateway: restored from ledger: %d suspended agent(s), %d revocation record(s)", restored.Suspended, restored.Revoked)
	}
	validator := identity.NewSPIFFEValidator(issuer.PublicKey(), cfg.TrustDomain, suspensionRegistry).
		WithRetiredKeys(retiredIdentityKeys).
		WithRevocations(revocations)

	finopsPolicies, err := finops.LoadPolicyRegistry(cfg.FinOpsPoliciesFile)
	if err != nil {
		log.Fatalf("nexus-gateway: cannot load FinOps policies: %v", err)
	}
	if finopsPolicies.DefaultMaxCostPerRequestUSD() <= 0 {
		log.Printf("nexus-gateway: default_max_cost_per_request_usd is not set; reserving min(budget, $%.2f) per request so bursts cannot overshoot budgets; set it to your real worst-case cost to allow more requests in flight", finops.FallbackMaxCostPerRequestUSD)
	}
	ledger := finops.NewLedger()
	budgetEnforcer := finops.NewEnforcer(finopsPolicies, ledger)
	spendRecorder := finops.NewRecorder(ledger)

	// Response records in the ledger carry the agent's spend for today.
	costLookup := func(agentID, taskID string) (float64, bool) {
		if agentID == "" {
			return 0, false
		}
		for _, s := range ledger.Snapshot() {
			if s.AgentID == agentID {
				return s.SpentUSD, true
			}
		}
		return 0, false
	}
	complianceSink := compliance.NewSink(chain, costLookup, cfg.MaxPromptExcerptBytes)
	complianceSink.SetFailClosed(cfg.FailClosed())
	if !cfg.FailClosed() {
		log.Printf("nexus-gateway: WARNING compliance_fail_closed is false: requests are forwarded even if their audit record cannot be written")
	}

	audit := logging.Fanout(logging.NewStdoutLogger(), complianceSink)

	srv, err := proxy.NewServer(cfg, validator, budgetEnforcer, spendRecorder, audit)
	if err != nil {
		log.Fatalf("nexus-gateway: cannot build the gateway: %v", err)
	}

	tokenLimits := identity.TokenLimits{
		PerIP:    identity.NewFailureLimiter(orDefault(cfg.TokenMaxFailuresPerIP, identity.DefaultMaxFailuresPerIP), cfg.TokenFailureWindow()),
		PerAgent: identity.NewFailureLimiter(orDefault(cfg.TokenMaxFailuresPerAgent, identity.DefaultMaxFailuresPerAgent), cfg.TokenFailureWindow()),
	}
	adminOnly := func(h http.HandlerFunc) http.Handler { return admin.Require(cfg.AdminTokenSHA256, h) }

	mux := http.NewServeMux()
	mux.HandleFunc("/nexus/identity/token", identity.TokenHandlerWithLimits(agentsRegistry, issuer, suspensionRegistry, tokenLimits))
	if cfg.PublicUsageEndpoint {
		log.Printf("nexus-gateway: WARNING public_usage_endpoint is true, /nexus/finops/usage needs no token")
		mux.HandleFunc("/nexus/finops/usage", finops.UsageHandler(ledger, finopsPolicies))
	} else {
		mux.Handle("/nexus/finops/usage", adminOnly(finops.UsageHandler(ledger, finopsPolicies)))
	}
	mux.Handle("/nexus/finops/policies", adminOnly(finops.PoliciesHandler(finopsPolicies)))
	mux.HandleFunc("/nexus/finops/dashboard", finops.DashboardHandler())
	mux.Handle("/nexus/control/suspend", adminOnly(compliance.SuspendHandler(suspensionRegistry, chain)))
	mux.Handle("/nexus/control/resume", adminOnly(compliance.ResumeHandler(suspensionRegistry, chain)))
	mux.Handle("/nexus/control/revoke", adminOnly(compliance.RevokeHandler(revocations, chain)))
	mux.Handle("/nexus/control/suspended", adminOnly(compliance.SuspendedListHandler(suspensionRegistry)))
	mux.HandleFunc("/nexus/compliance/verify", compliance.VerifyHandler(cfg.ComplianceLedgerFile, cfg.ComplianceAnchorFile, anchorKeys))
	mux.Handle("/", srv.Handler())

	httpServer := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout(),
	}

	go func() {
		log.Printf("nexus-gateway: listening on %s (config %s, trust domain %s, ledger %s)", cfg.ListenAddr, *configPath, cfg.TrustDomain, cfg.ComplianceLedgerFile)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("nexus-gateway: server stopped with an error: %v", err)
		}
	}()

	waitForShutdown(httpServer, cfg.ShutdownTimeout())
}

func orDefault(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

func waitForShutdown(srv *http.Server, timeout time.Duration) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	log.Println("nexus-gateway: shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("nexus-gateway: forced shutdown after timeout: %v", err)
	}
}

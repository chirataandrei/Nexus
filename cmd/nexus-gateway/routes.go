package main

import (
	"log"
	"net/http"

	"nexus-gateway/internal/admin"
	"nexus-gateway/internal/compliance"
	"nexus-gateway/internal/control"
	"nexus-gateway/internal/finops"
	"nexus-gateway/internal/identity"
)

// routes maps every URL. Anything outside /nexus/ goes to the proxy.
func (gw *gateway) routes() http.Handler {
	adminOnly := func(h http.Handler) http.Handler { return admin.Require(gw.cfg.AdminTokenSHA256, h) }

	var usage http.Handler = finops.UsageHandler(gw.spend, gw.policies)
	if gw.cfg.PublicUsageEndpoint {
		log.Printf("nexus-gateway: WARNING public_usage_endpoint is true, /nexus/finops/usage needs no token")
	} else {
		usage = adminOnly(usage)
	}

	mux := http.NewServeMux()

	// Public: the caller brings its own proof, or there is nothing to hide.
	mux.Handle("/nexus/identity/token", identity.TokenHandler(gw.agents, gw.issuer, gw.suspensions, gw.tokenLimits()))
	mux.Handle("/nexus/finops/dashboard", finops.DashboardHandler())
	mux.Handle("/nexus/compliance/verify", compliance.VerifyHandler(gw.chain))

	// Operators only.
	mux.Handle("/nexus/finops/usage", usage)
	mux.Handle("/nexus/finops/policies", adminOnly(finops.PoliciesHandler(gw.policies)))
	mux.Handle("/nexus/control/suspend", adminOnly(control.SuspendHandler(gw.suspensions, gw.chain)))
	mux.Handle("/nexus/control/resume", adminOnly(control.ResumeHandler(gw.suspensions, gw.chain)))
	mux.Handle("/nexus/control/revoke", adminOnly(control.RevokeHandler(gw.revocations, gw.chain)))
	mux.Handle("/nexus/control/suspended", adminOnly(control.SuspendedListHandler(gw.suspensions)))

	// Agents, with the token checked by the proxy.
	mux.Handle("/", gw.proxy)
	return mux
}

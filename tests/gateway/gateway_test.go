// Package gateway_test runs the real nexus-gateway program.
package gateway_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"nexus-gateway/internal/admin"
	"nexus-gateway/internal/config"
)

// setup builds the gateway and writes a configuration for it in a temp
// directory. The only upstream doesn't exist.
func setup(t *testing.T, listenAddr, adminToken string) (bin, configPath, dir string) {
	t.Helper()
	dir = t.TempDir()
	bin = filepath.Join(dir, "nexus-gateway")
	build := exec.Command("go", "build", "-o", bin, "./cmd/nexus-gateway")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	path := func(name string) string { return filepath.Join(dir, name) }
	cfg, err := json.Marshal(config.Config{
		ListenAddr:                listenAddr,
		TrustDomain:               "test.trust",
		AgentsFile:                path("agents.json"),
		IdentityKeyFile:           path("identity.key.json"),
		AdminTokenSHA256:          admin.HashToken(adminToken),
		FinOpsPoliciesFile:        path("finops.json"),
		ComplianceLedgerFile:      path("ledger.jsonl"),
		ComplianceRetentionMonths: 6,
		Upstreams:                 []config.Upstream{{Name: "llm", PathPrefix: "/v1/llm", TargetURL: "http://127.0.0.1:1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"config.json": string(cfg),
		"finops.json": `{}`,
		"agents.json": `{"agents":[{"agent_id":"a","secret_hash":"unused"}]}`,
	} {
		if err := os.WriteFile(path(name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return bin, path("config.json"), dir
}

func listen(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// Forgetting the admin check on a route would open the kill switch to
// anyone.
func TestRoutes_WhoCanCallWhat(t *testing.T) {
	ln := listen(t)
	addr := ln.Addr().String()
	ln.Close()
	bin, cfg, _ := setup(t, addr, "admin-token")

	var log bytes.Buffer
	gw := exec.Command(bin, "-config", cfg)
	gw.Stdout, gw.Stderr = &log, &log
	if err := gw.Start(); err != nil {
		t.Fatal(err)
	}
	stopped := false
	stop := func() error {
		stopped = true
		_ = gw.Process.Signal(syscall.SIGTERM)
		return gw.Wait()
	}
	defer func() {
		if !stopped {
			_ = stop()
		}
	}()

	status := func(method, path, token string) (int, error) {
		req, err := http.NewRequest(method, "http://"+addr+path, nil)
		if err != nil {
			return 0, err
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err
		}
		resp.Body.Close()
		return resp.StatusCode, nil
	}
	ready := false
	for deadline := time.Now().Add(10 * time.Second); !ready && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		_, err := status("GET", "/nexus/compliance/verify", "")
		ready = err == nil
	}
	if !ready {
		_ = stop()
		t.Fatalf("the gateway did not start:\n%s", log.String())
	}

	for _, tc := range []struct {
		method, path string
		noToken      int
		adminToken   int
	}{
		{"POST", "/nexus/control/suspend", 401, 400}, // 400: past the admin check, empty body
		{"POST", "/nexus/control/resume", 401, 400},
		{"POST", "/nexus/control/revoke", 401, 400},
		{"GET", "/nexus/control/suspended", 401, 200},
		{"GET", "/nexus/finops/usage", 401, 200},
		{"GET", "/nexus/finops/policies", 401, 200},
		{"GET", "/nexus/finops/dashboard", 200, 200},
		{"GET", "/nexus/compliance/verify", 200, 200},
		{"POST", "/nexus/identity/token", 400, 400},
		{"GET", "/v1/llm/x", 401, 401}, // the admin token is no agent token
		{"GET", "/nowhere", 404, 404},
	} {
		for token, want := range map[string]int{"": tc.noToken, "admin-token": tc.adminToken} {
			if got, err := status(tc.method, tc.path, token); err != nil || got != want {
				t.Errorf("%s %s with token %q = %d (%v), want %d", tc.method, tc.path, token, got, err, want)
			}
		}
	}
	if got, err := status("POST", "/nexus/control/suspend", "wrong"); err != nil || got != 401 {
		t.Errorf("wrong admin token = %d (%v), want 401", got, err)
	}

	if err := stop(); err != nil {
		t.Errorf("SIGTERM must end in a clean exit: %v\n%s", err, log.String())
	}
}

// A second gateway started by mistake must not sign the ledger the first
// one is still writing.
func TestBusyPortTouchesNoFiles(t *testing.T) {
	ln := listen(t)
	defer ln.Close()
	bin, cfg, dir := setup(t, ln.Addr().String(), "admin-token")

	out, err := exec.Command(bin, "-config", cfg).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "address already in use") {
		t.Fatalf("err = %v, output %s; want a busy port error", err, out)
	}
	for _, name := range []string{"ledger.jsonl", "identity.key.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s exists after a failed start", name)
		}
	}
}

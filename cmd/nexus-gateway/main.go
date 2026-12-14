// Command nexus-gateway runs the gateway between AI agents and their
// upstreams (LLM APIs, internal services).
//
// main.go starts and stops the server, gateway.go builds its parts from
// the configuration, and routes.go lists the endpoints.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nexus-gateway/internal/config"
)

func main() {
	configPath := flag.String("config", "configs/config.json", "path to the JSON configuration file")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	if err := run(*configPath); err != nil {
		log.Fatalf("nexus-gateway: %v", err)
	}
}

func run(configPath string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	// Take the port before touching any file: a second gateway started by
	// mistake must not sign the ledger the first one is still writing.
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()
	gw, err := newGateway(cfg)
	if err != nil {
		return err
	}
	defer gw.close()

	srv := &http.Server{Handler: gw.routes(), ReadHeaderTimeout: cfg.ReadHeaderTimeout()}
	log.Printf("nexus-gateway: listening on %s (config %s, trust domain %s, ledger %s)", cfg.ListenAddr, configPath, cfg.TrustDomain, cfg.ComplianceLedgerFile)
	return serve(srv, ln, cfg.ShutdownTimeout())
}

// serve runs srv until SIGINT or SIGTERM, then gives requests in flight
// up to timeout to finish.
func serve(srv *http.Server, ln net.Listener, timeout time.Duration) error {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(ln) }()

	select {
	case err := <-failed:
		return fmt.Errorf("server stopped with an error: %w", err)
	case <-stop:
	}

	log.Println("nexus-gateway: shutting down")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("nexus-gateway: forced shutdown after timeout: %v", err)
	}
	return nil
}

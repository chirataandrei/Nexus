// Command nexus-demo shows in the browser what the gateway is for. It
// starts the real gateway binary in a temp directory, with fake services
// behind it. Run it from the repository root (make demo).
//
// The first page (story.go, story.html) plays the same hijacked agent with
// and without Nexus. The second (steps.go, steps.html) goes through every
// mechanism and shows each request from all sides. lab.go runs the gateway
// for both.
package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
)

//go:embed story.html
var storyPage []byte

//go:embed steps.html
var stepsPage []byte

func main() {
	addr := flag.String("addr", "127.0.0.1:8090", "listen address of the demo page")
	open := flag.Bool("open", true, "open the page in the browser")
	flag.Parse()
	if err := run(*addr, *open); err != nil {
		log.Fatalf("nexus-demo: %v", err)
	}
}

func run(addr string, open bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("%w (pick another address with -addr)", err)
	}
	fmt.Println("nexus-demo: building and starting the gateway...")
	l, err := startLab()
	if err != nil {
		return err
	}
	var mu sync.Mutex // guards l, and keeps steps from interleaving
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		l.close()
	}()

	// renew starts over with a new gateway. Hold mu.
	renew := func() error {
		fresh, err := startLab()
		if err != nil {
			return err
		}
		l.close()
		l = fresh
		return nil
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", servePage(storyPage))
	mux.HandleFunc("GET /steps", servePage(stepsPage))
	mux.HandleFunc("POST /story/{scene}", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		// The first scene needs a full mailbox and an unspent budget.
		if name := r.PathValue("scene"); name == "work" && l.storyStarted {
			if err := renew(); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		} else if name != "work" && !l.storyStarted {
			http.Error(w, "the story has to start with its first scene", http.StatusConflict)
			return
		}
		result, err := l.play(r.PathValue("scene"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, result)
	})
	mux.HandleFunc("POST /run/{step}", func(w http.ResponseWriter, r *http.Request) {
		step, ok := steps[r.PathValue("step")]
		if !ok {
			http.NotFound(w, r)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		exchanges, err := step(l)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, exchanges)
	})
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if err := renew(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})

	srv := &http.Server{Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	url := "http://" + ln.Addr().String()
	fmt.Printf("nexus-demo: open %s (Ctrl+C to stop)\n", url)
	if open {
		openBrowser(url)
	}
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func servePage(page []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// openBrowser is best effort; the URL is printed anyway.
func openBrowser(url string) {
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", url).Start()
	case "linux":
		_ = exec.Command("xdg-open", url).Start()
	}
}

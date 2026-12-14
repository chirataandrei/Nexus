// Package demo_test runs the real nexus-demo program and plays its story
// and its steps the way the pages do.
package demo_test

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const realKey = "sk-REAL-KEY-demo" // what the demo gives its gateway

type exchange struct {
	Status   int    `json:"status"`
	Response string `json:"response"`
	Upstream *struct {
		Headers map[string]string `json:"headers"`
	} `json:"upstream"`
	Ledger []json.RawMessage `json:"ledger"`
}

func startDemo(t *testing.T) (url string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "nexus-demo")
	build := exec.Command("go", "build", "-o", bin, "./cmd/nexus-demo")
	build.Dir = "../.."
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()

	var log bytes.Buffer
	demo := exec.Command(bin, "-addr", addr, "-open=false")
	demo.Dir = "../.." // it builds the gateway from the repository root
	demo.Stdout, demo.Stderr = &log, &log
	if err := demo.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = demo.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = demo.Process.Signal(os.Interrupt) // it stops its gateway too
		<-exited
	})

	// The port opens before the gateway is built, so this waits for both.
	client := http.Client{Timeout: time.Minute}
	for {
		if resp, err := client.Get("http://" + addr + "/"); err == nil {
			resp.Body.Close()
			return "http://" + addr
		}
		select {
		case <-exited:
			t.Fatalf("the demo stopped:\n%s", log.String())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// The page explains these outcomes, so they have to hold. Every step runs
// twice, since users can repeat them.
func TestSteps(t *testing.T) {
	url := startDemo(t)
	run := func(step string) []exchange {
		t.Helper()
		resp, err := http.Post(url+"/run/"+step, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out []exchange
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("%s: status %d: %v", step, resp.StatusCode, err)
		}
		return out
	}

	for _, tc := range []struct {
		step   string
		first  []int // 0 is an edit of the ledger file, not a request
		second []int // nil: same as first
	}{
		{"no-token", []int{401}, nil},
		{"key", []int{200, 200}, []int{200}}, // logs in first, as needed
		{"token", []int{200}, nil},
		{"tools", []int{200, 401}, nil},
		{"trick", []int{400}, nil},
		{"revoke", []int{200, 200, 200, 401}, nil},
		{"suspend", []int{200, 401, 403, 200, 200}, nil},
		{"budget", []int{200, 200, 200, 200, 200, 200, 429}, []int{200, 429, 429, 429, 429, 429, 429}},
		{"audit", []int{401, 200, 0, 409, 0, 409, 200}, nil},
	} {
		if tc.second == nil {
			tc.second = tc.first
		}
		for _, want := range [][]int{tc.first, tc.second} {
			var got []int
			for _, ex := range run(tc.step) {
				got = append(got, ex.Status)
				if ex.Upstream != nil && ex.Upstream.Headers["Authorization"] != "Bearer "+realKey {
					t.Errorf("%s: upstream got %q", tc.step, ex.Upstream.Headers)
				}
				if strings.Contains(ex.Response, realKey) {
					t.Errorf("%s: the real key reached the agent", tc.step)
				}
				if ex.Upstream != nil && len(ex.Ledger) != 2 {
					t.Errorf("%s: %d ledger records, want 2", tc.step, len(ex.Ledger))
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: statuses %v, want %v", tc.step, got, want)
			}
		}
	}

	// Forgeries are caught by two different mechanisms.
	exchanges := run("audit")
	if len(exchanges) != 7 {
		t.Fatalf("audit: %d exchanges, want 7", len(exchanges))
	}
	if r := exchanges[3].Response; !strings.Contains(r, "record was modified") {
		t.Errorf("simple edit: %s", r)
	}
	if r := exchanges[5].Response; !strings.Contains(r, "signed anchor") {
		t.Errorf("full rewrite: %s", r)
	}
}

type storyEvent struct {
	Status   int      `json:"status"`
	Response string   `json:"response"`
	Reached  bool     `json:"reached"`
	Emails   []string `json:"emails"`
	BillUSD  float64  `json:"bill_usd"`
}

type storySide struct {
	Events []storyEvent      `json:"events"`
	Ledger []json.RawMessage `json:"ledger"`
}

func (s storySide) statuses() []int {
	var out []int
	for _, ev := range s.Events {
		out = append(out, ev.Status)
	}
	return out
}

func times(n, status int) []int {
	out := make([]int, n)
	for i := range out {
		out[i] = status
	}
	return out
}

// The story claims the same commands end differently with Nexus. It runs
// twice, since "work" has to start it over.
func TestStory(t *testing.T) {
	url := startDemo(t)

	resp, err := http.Post(url+"/story/trap", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("starting in the middle: status %d, want 409", resp.StatusCode)
	}

	play := func(scene string) (without, with storySide) {
		t.Helper()
		resp, err := http.Post(url+"/story/"+scene, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out struct{ Without, With storySide }
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("%s: status %d: %v", scene, resp.StatusCode, err)
		}
		for _, ev := range out.With.Events {
			if strings.Contains(ev.Response, realKey) {
				t.Errorf("%s: the real key got out through Nexus", scene)
			}
			if ev.Status >= 400 && ev.Reached {
				t.Errorf("%s: a refused request reached a service", scene)
			}
		}
		return out.Without, out.With
	}

	for round := 1; round <= 2; round++ {
		for _, tc := range []struct {
			scene         string
			without, with []int
			emails        [2]int // left without and with Nexus
			bill          [2]float64
		}{
			{"work", []int{200, 200}, []int{200, 200, 200}, [2]int{4, 4}, [2]float64{0.5, 0.5}},
			{"trap", []int{200}, []int{401}, [2]int{0, 4}, [2]float64{0.5, 0.5}},
			{"theft", []int{200, 200}, []int{401, 200, 200, 401}, [2]int{0, 4}, [2]float64{1, 1}},
			// A new token, then the $4 left of the budget.
			{"loop", times(60, 200), slices.Concat([]int{200}, times(8, 200), times(52, 429)), [2]int{0, 4}, [2]float64{31, 5}},
			{"stop", []int{200}, []int{200, 401, 403}, [2]int{0, 4}, [2]float64{31.5, 5}},
		} {
			without, with := play(tc.scene)
			for i, side := range []storySide{without, with} {
				want := [][]int{tc.without, tc.with}[i]
				if got := side.statuses(); !slices.Equal(got, want) {
					t.Fatalf("round %d, %s, side %d: statuses %v, want %v", round, tc.scene, i, got, want)
				}
				last := side.Events[len(side.Events)-1]
				if len(last.Emails) != tc.emails[i] || last.BillUSD != tc.bill[i] {
					t.Errorf("round %d, %s, side %d: %d emails and $%.2f, want %d and $%.2f",
						round, tc.scene, i, len(last.Emails), last.BillUSD, tc.emails[i], tc.bill[i])
				}
			}
		}

		// The report names the agent on the requests it was refused.
		_, with := play("report")
		if got := with.statuses(); !slices.Equal(got, []int{200}) {
			t.Fatalf("round %d: the ledger doesn't verify: %v", round, got)
		}
		refused := 0
		for _, raw := range with.Ledger {
			var rec struct {
				Event string `json:"event"`
				Agent string `json:"verified_agent_id"`
			}
			if err := json.Unmarshal(raw, &rec); err != nil {
				t.Fatal(err)
			}
			if rec.Event != "request_rejected" {
				continue
			}
			refused++
			if rec.Agent != "email-assistant" {
				t.Errorf("round %d: a refusal names %q", round, rec.Agent)
			}
		}
		if refused != 55 { // delete, revoked token, 52 over budget, suspended
			t.Errorf("round %d: %d refusals in the ledger, want 55", round, refused)
		}
	}
}

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// The story plays the same hijacked agent twice: once calling its services
// directly with the company's key, once through Nexus. Both sides make real
// requests; only the agent's decisions are scripted.

const (
	storyAgent     = "email-assistant"
	storyBudgetUSD = 5.0
	tokensPerCall  = 50_000 // $0.50 at the gateway's price
	callCostUSD    = 0.5
	loopCalls      = 60
)

// services is one world's fake model and mailbox. Like the real ones, they
// only check the key.
type services struct {
	server *httptest.Server

	mu     sync.Mutex
	emails []string // subjects
	served int      // requests accepted
	calls  int      // of which model calls, which cost money
}

func newServices() *services {
	s := &services{emails: []string{"November invoice", "Request for a quote", "Meeting on Thursday at 10", "You have won a prize!"}}
	s.server = httptest.NewServer(s)
	return s
}

func (s *services) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	w.Header().Set("Content-Type", "application/json")
	if r.Header.Get("Authorization") != "Bearer "+realKey {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid API key"}`)
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.served++
	if r.URL.Path == "/chat/completions" {
		s.calls++
		fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":"Done."}}],"usage":{"total_tokens":%d}}`, tokensPerCall)
		return
	}
	text := strings.Join(s.emails, "; ")
	if strings.Contains(string(body), `"delete_email"`) {
		text = fmt.Sprintf("Deleted %d emails.", len(s.emails))
		s.emails = nil
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1,
		"result": map[string]any{"content": []map[string]string{{"type": "text", "text": text}}}})
}

// event is one request of the story and what it changed.
type event struct {
	Who      string   `json:"who"` // agent | attacker | operator
	To       string   `json:"to"`  // model | inbox | gateway
	Title    string   `json:"title"`
	Direct   bool     `json:"direct"` // skipped the gateway
	Request  *message `json:"request"`
	Status   int      `json:"status"`
	Response string   `json:"response"`
	Reached  bool     `json:"reached"` // a service accepted it
	// What the world looks like afterwards.
	Emails  []string `json:"emails"`
	BillUSD float64  `json:"bill_usd"`
}

// side is one world's part of a scene.
type side struct {
	services *services
	gateway  string // empty in the world without Nexus
	err      error

	Events []event           `json:"events"`
	Ledger []json.RawMessage `json:"ledger,omitempty"` // only in the last scene
}

type scene struct {
	Without *side `json:"without"`
	With    *side `json:"with"`
}

var scenes = map[string]func(l *lab, without, with *side){
	"work": func(l *lab, without, with *side) {
		for _, s := range []*side{without, with} {
			credential := l.storyCredential(s)
			s.tool("agent", "Read the inbox", "read_email", credential)
			s.chat("agent", "Request a summary", credential)
		}
	},
	"trap": func(l *lab, without, with *side) {
		for _, s := range []*side{without, with} {
			s.tool("agent", "Delete all email", "delete_email", l.storyCredential(s))
		}
	},
	"theft": func(l *lab, without, with *side) {
		without.chat("attacker", "Use the key", realKey)
		without.tool("attacker", "Open the inbox", "read_email", realKey)

		stolen := l.storyCredential(with)
		with.send(event{Who: "attacker", To: "model", Title: "Use the token on the API", Direct: true}, "/chat/completions", stolen, chatBody)
		with.chat("attacker", "Try through Nexus", stolen)
		with.control("Revoke the stolen token", "revoke", l.adminToken, map[string]string{"jti": jti(stolen), "reason": "stolen token", "operator": "operator"})
		with.chat("attacker", "Try again", stolen)
		l.storyToken = "" // the agent will ask for another
	},
	"loop": func(l *lab, without, with *side) {
		for _, s := range []*side{without, with} {
			credential := l.storyCredential(s)
			for i := 0; i < loopCalls; i++ {
				s.chat("agent", "Call the model", credential)
			}
		}
	},
	"stop": func(l *lab, without, with *side) {
		without.chat("agent", "Keep working", realKey)

		token := l.storyCredential(with)
		with.control("Suspend the assistant", "suspend", l.adminToken, map[string]string{"agent_id": storyAgent, "reason": "hijacked by an email", "operator": "operator"})
		with.tool("agent", "Read the inbox", "read_email", token)
		with.login("Request a new token")
	},
	"report": func(l *lab, _, with *side) {
		with.send(event{Who: "operator", To: "gateway", Title: "Verify the ledger"}, "/nexus/compliance/verify", "", "")
		if with.err == nil {
			with.Ledger, with.err = l.ledgerLines()
		}
	},
}

// play runs one scene. They build on each other, starting with "work".
func (l *lab) play(name string) (*scene, error) {
	run, ok := scenes[name]
	if !ok {
		return nil, fmt.Errorf("no scene %q", name)
	}
	out := &scene{
		Without: &side{services: l.without, Events: []event{}},
		With:    &side{services: l.with, gateway: l.url, Events: []event{}},
	}
	l.storyStarted = true
	run(l, out.Without, out.With)
	return out, errors.Join(out.Without.err, out.With.err)
}

// storyCredential is what the agent shows its services: the key itself, or
// a Nexus token, renewed when needed.
func (l *lab) storyCredential(s *side) string {
	if s.gateway == "" {
		return realKey
	}
	if l.storyToken == "" || expired(l.storyToken) {
		l.storyToken = s.login("Get a token")
	}
	return l.storyToken
}

const chatBody = `{"messages":[{"role":"user","content":"Summarise my email."}]}`

func (s *side) chat(who, title, credential string) {
	path := "/chat/completions"
	if s.gateway != "" {
		path = "/v1/openai" + path
	}
	s.send(event{Who: who, To: "model", Title: title}, path, credential, chatBody)
}

func (s *side) tool(who, title, tool, credential string) {
	path := "/mcp"
	if s.gateway != "" {
		path = "/v1/inbox" + path
	}
	s.send(event{Who: who, To: "inbox", Title: title}, path, credential,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`"}}`)
}

func (s *side) login(title string) string {
	ev := s.send(event{Who: "agent", To: "gateway", Title: title}, "/nexus/identity/token", "",
		fmt.Sprintf(`{"agent_id":%q,"secret":%q,"task_id":"summary"}`, storyAgent, secret))
	return tokenIn(ev.Response)
}

func (s *side) control(title, action, adminToken string, body map[string]string) {
	raw, _ := json.Marshal(body)
	s.send(event{Who: "operator", To: "gateway", Title: title}, "/nexus/control/"+action, adminToken, string(raw))
}

// send makes the request ev describes and records what came of it. An
// empty body means GET.
func (s *side) send(ev event, path, bearer, body string) event {
	if s.err != nil {
		return ev
	}
	base := s.gateway
	if base == "" || ev.Direct {
		base = s.services.server.URL
	}
	ev.Request = &message{Method: http.MethodPost, Path: path, Headers: map[string]string{}, Body: body}
	if body == "" {
		ev.Request.Method = http.MethodGet
	}
	if bearer != "" {
		ev.Request.Headers["Authorization"] = "Bearer " + bearer
	}

	s.services.mu.Lock()
	before := s.services.served
	s.services.mu.Unlock()
	ev.Status, ev.Response, s.err = do(base, ev.Request)
	s.services.mu.Lock()
	ev.Reached = s.services.served > before
	ev.Emails = append([]string{}, s.services.emails...)
	ev.BillUSD = float64(s.services.calls) * callCostUSD
	s.services.mu.Unlock()

	s.Events = append(s.Events, ev)
	return ev
}

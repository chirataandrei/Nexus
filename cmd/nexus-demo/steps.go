package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"nexus-gateway/internal/compliance"
)

// steps maps the step IDs used by steps.html to what they do. Each can run
// on its own, in any order and more than once.
var steps = map[string]func(*lab) ([]exchange, error){
	"no-token": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) { s.chat("The agent calls the model without identifying itself", "") })
	},
	"token": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) { l.token = s.login(mainAgent, "The agent exchanges its secret for a token") })
	},
	"key": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) { s.chat("The agent uses its token", s.mainToken()) })
	},
	"tools": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) {
			s.tool("Read email: the token has email:read", `{"name":"read_email"}`)
			s.tool("Delete email: the token lacks email:delete", `{"name":"delete_email"}`)
		})
	},
	"trick": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) {
			s.tool("The agent hides delete_email behind a second name", `{"name":"delete_email","Name":"read_email"}`)
		})
	},
	"revoke": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) {
			stolen := s.login(mainAgent, "The agent gets a token, which is then stolen")
			s.chat("The attacker uses it, and it works", stolen)
			s.control("The operator revokes only this token", "revoke", map[string]string{"jti": jti(stolen), "reason": "stolen token", "operator": "operator"})
			s.chat("The attacker tries again", stolen)
		})
	},
	"suspend": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) {
			token := s.mainToken()
			s.control("The operator suspends the agent", "suspend", map[string]string{"agent_id": mainAgent, "reason": "unusual behaviour", "operator": "operator"})
			s.chat("The token it already had no longer works", token)
			s.login(mainAgent, "It cannot get a new one either")
			s.control("The operator resumes the agent", "resume", map[string]string{"agent_id": mainAgent, "operator": "operator"})
			s.chat("Everything works again", token)
		})
	},
	"budget": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) {
			token := s.login(loopAgent, "Another agent, with a budget of $0.05 per day")
			for i := 1; i <= 6; i++ {
				s.chat(fmt.Sprintf("Call %d, $0.01 each", i), token)
			}
		})
	},
	"audit": func(l *lab) ([]exchange, error) {
		return l.script(func(s *script) {
			s.tool("The agent tries to delete email and is refused", `{"name":"delete_email"}`)
			s.verify("The ledger is intact")
			s.tamper("Someone changes “rejected” to “allowed” in the file", false)
			s.tamper("A more careful attempt: every hash is recomputed too", true)
			s.verify("The original file, restored")
		})
	},
}

// script collects exchanges and stops doing anything after an error.
type script struct {
	l   *lab
	out []exchange
	err error
}

func (l *lab) script(play func(*script)) ([]exchange, error) {
	s := &script{l: l}
	play(s)
	return s.out, s.err
}

func (s *script) send(who, title, method, path, bearer, body string) exchange {
	if s.err != nil {
		return exchange{}
	}
	ex, err := s.l.send(who, title, method, path, bearer, body)
	s.out, s.err = append(s.out, ex), err
	return ex
}

func (s *script) chat(title, token string) {
	s.send("agent", title, http.MethodPost, "/v1/llm/chat/completions", token, `{"messages":[{"role":"user","content":"Hello!"}]}`)
}

func (s *script) tool(title, params string) {
	s.send("agent", title, http.MethodPost, "/v1/email/mcp", s.mainToken(),
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":`+params+`}`)
}

// login returns the new token, or "" if the gateway refused.
func (s *script) login(agentID, title string) string {
	ex := s.send("agent", title, http.MethodPost, "/nexus/identity/token", "",
		fmt.Sprintf(`{"agent_id":%q,"secret":%q,"task_id":"task-1"}`, agentID, secret))
	return tokenIn(ex.Response)
}

// mainToken returns the main agent's token, getting a new one if there is
// none or it has expired.
func (s *script) mainToken() string {
	if s.l.token == "" || expired(s.l.token) {
		s.l.token = s.login(mainAgent, "First, the agent requests a token")
	}
	return s.l.token
}

func (s *script) control(title, action string, body map[string]string) {
	raw, _ := json.Marshal(body)
	s.send("operator", title, http.MethodPost, "/nexus/control/"+action, s.l.adminToken, string(raw))
}

func (s *script) verify(title string) exchange {
	return s.send("operator", title, http.MethodGet, "/nexus/compliance/verify", "", "")
}

// tamper turns the last refusal in the ledger file into an approval, asks
// the gateway to verify the file, and puts the original back.
func (s *script) tamper(title string, fixHashes bool) {
	if s.err != nil {
		return
	}
	original, err := os.ReadFile(s.l.ledgerPath())
	if err != nil {
		s.err = err
		return
	}
	forged, before, after, err := forge(original, fixHashes)
	if err == nil {
		err = os.WriteFile(s.l.ledgerPath(), forged, 0o600)
	}
	if err != nil {
		s.err = err
		return
	}
	defer func() {
		s.err = errors.Join(s.err, os.WriteFile(s.l.ledgerPath(), original, 0o600))
	}()
	s.out = append(s.out, exchange{Who: "intruder", Title: title, Before: before, After: after})
	s.verify("Verifying the altered ledger")
}

func forge(ledger []byte, fixHashes bool) (forged []byte, before, after json.RawMessage, err error) {
	var records []compliance.Record
	target := -1
	for _, line := range bytes.Split(bytes.TrimSpace(ledger), []byte("\n")) {
		var rec compliance.Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, nil, nil, err
		}
		if rec.Event == compliance.EventRequestRejected {
			target = len(records)
		}
		records = append(records, rec)
	}
	if target < 0 {
		return nil, nil, nil, errors.New("no refusal in the ledger to tamper with")
	}

	before, _ = json.Marshal(records[target])
	records[target].Decision = "allowed"
	if fixHashes {
		for i := target; i < len(records); i++ {
			if i > 0 {
				records[i].PrevHash = records[i-1].Hash
			}
			records[i].Hash = ""
			raw, _ := json.Marshal(records[i])
			sum := sha256.Sum256(raw)
			records[i].Hash = hex.EncodeToString(sum[:])
		}
	}
	after, _ = json.Marshal(records[target])

	for _, rec := range records {
		raw, _ := json.Marshal(rec)
		forged = append(append(forged, raw...), '\n')
	}
	return forged, before, after, nil
}

// tokenIn returns the token from a login response, or "".
func tokenIn(response string) string {
	var resp struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal([]byte(response), &resp)
	return resp.Token
}

type claims struct {
	JTI string `json:"jti"`
	Exp int64  `json:"exp"`
}

func decode(token string) (c claims) {
	if parts := strings.Split(token, "."); len(parts) == 3 {
		raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
		_ = json.Unmarshal(raw, &c)
	}
	return c
}

func jti(token string) string { return decode(token).JTI }

func expired(token string) bool { return time.Now().Unix() >= decode(token).Exp-5 }

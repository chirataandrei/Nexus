package proxy

import (
	"bytes"
	"encoding/json"
)

// maxSSELineBytes bounds the memory used per stream. Longer lines are
// passed through but not metered. It has to fit OpenAI's
// "response.completed" event, which repeats the whole answer.
const maxSSELineBytes = 4 << 20

// sseUsage collects token usage from a stream's "data:" lines. Providers
// spread it over several events: Anthropic reports input tokens in
// message_start and the final output tokens in message_delta. The counts
// are cumulative, so the largest value of each field is the right one.
type sseUsage struct {
	line    []byte // the current, unfinished line
	skip    bool   // the current line is over the limit
	maximum map[string]int64
}

func (u *sseUsage) write(p []byte) {
	for len(p) > 0 {
		chunk, rest, complete := bytes.Cut(p, []byte("\n"))
		p = rest
		if len(u.line)+len(chunk) > maxSSELineBytes {
			u.line, u.skip = nil, true
		}
		if !u.skip {
			u.line = append(u.line, chunk...)
		}
		if complete {
			u.endLine()
		}
	}
}

func (u *sseUsage) endLine() {
	if !u.skip {
		u.parse(u.line)
	}
	u.line, u.skip = u.line[:0], false
}

func (u *sseUsage) parse(line []byte) {
	data, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok || !bytes.Contains(data, []byte(`"usage"`)) {
		return
	}
	type fields map[string]json.RawMessage
	type holder struct {
		Usage fields `json:"usage"`
	}
	var event struct {
		holder
		Message  holder `json:"message"`  // Anthropic message_start
		Response holder `json:"response"` // OpenAI Responses API
	}
	// An error is fine: "message" may be a plain string in some events, and
	// the fields that do match are still filled in.
	_ = json.Unmarshal(data, &event)
	for _, usage := range []fields{event.Usage, event.Message.Usage, event.Response.Usage} {
		for name, raw := range usage {
			var n int64
			if json.Unmarshal(raw, &n) != nil || n <= u.maximum[name] {
				continue // not a count, or not news
			}
			if u.maximum == nil {
				u.maximum = make(map[string]int64)
			}
			u.maximum[name] = n
		}
	}
}

// payload returns the collected usage in the shape of a regular response
// body. ok is false if the stream reported none.
func (u *sseUsage) payload() (body []byte, ok bool) {
	u.endLine() // the last line may lack a newline
	if len(u.maximum) == 0 {
		return nil, false
	}
	body, err := json.Marshal(map[string]any{"usage": u.maximum})
	return body, err == nil
}

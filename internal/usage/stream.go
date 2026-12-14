package usage

import (
	"bytes"
	"encoding/json"
)

// MaxLineBytes bounds the memory used per stream. Longer lines are
// passed through but not metered. It has to fit OpenAI's
// "response.completed" event, which repeats the whole answer.
const MaxLineBytes = 4 << 20

// Stream collects token usage from an SSE stream's "data:" lines. Providers
// spread it over several events: Anthropic reports input tokens in
// message_start and the final output tokens in message_delta. The counts
// are cumulative, so the largest value of each field is the right one.
type Stream struct {
	line    []byte // the current, unfinished line
	skip    bool   // the current line is over the limit
	maximum map[string]int64
}

// Write takes the next piece of the stream, however it was split.
func (s *Stream) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		chunk, rest, complete := bytes.Cut(p, []byte("\n"))
		p = rest
		if len(s.line)+len(chunk) > MaxLineBytes {
			s.line, s.skip = nil, true
		}
		if !s.skip {
			s.line = append(s.line, chunk...)
		}
		if complete {
			s.endLine()
		}
	}
	return n, nil
}

func (s *Stream) endLine() {
	if !s.skip {
		s.parse(s.line)
	}
	s.line, s.skip = s.line[:0], false
}

func (s *Stream) parse(line []byte) {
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
			if json.Unmarshal(raw, &n) != nil || n <= s.maximum[name] {
				continue // not a count, or not news
			}
			if s.maximum == nil {
				s.maximum = make(map[string]int64)
			}
			s.maximum[name] = n
		}
	}
}

// Payload returns the collected usage in the shape of a regular response
// body. ok is false if the stream reported none.
func (s *Stream) Payload() (body []byte, ok bool) {
	s.endLine() // the last line may lack a newline
	if len(s.maximum) == 0 {
		return nil, false
	}
	body, err := json.Marshal(map[string]any{"usage": s.maximum})
	return body, err == nil
}

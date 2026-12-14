// Package usage reads how many tokens a call used from the answers of LLM
// providers: usage.go from a regular JSON body, stream.go from a stream.
package usage

import "encoding/json"

// Tokens reads total tokens from an OpenAI or Anthropic "usage"
// object. ok is false for bodies without one, e.g. internal tools.
func Tokens(body []byte) (int, bool) {
	var resp struct {
		Usage *struct {
			TotalTokens      int `json:"total_tokens"`      // OpenAI
			PromptTokens     int `json:"prompt_tokens"`     // OpenAI
			CompletionTokens int `json:"completion_tokens"` // OpenAI
			InputTokens      int `json:"input_tokens"`      // Anthropic
			OutputTokens     int `json:"output_tokens"`     // Anthropic
		} `json:"usage"`
	}
	if json.Unmarshal(body, &resp) != nil || resp.Usage == nil {
		return 0, false
	}
	u := resp.Usage
	if u.TotalTokens > 0 {
		return u.TotalTokens, true
	}
	if sum := u.PromptTokens + u.CompletionTokens + u.InputTokens + u.OutputTokens; sum > 0 {
		return sum, true
	}
	return 0, false
}

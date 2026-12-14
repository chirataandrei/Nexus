package usage_test

import (
	"testing"

	"nexus-gateway/internal/usage"
)

func TestTokens_OpenAIShape_TotalTokens(t *testing.T) {
	body := []byte(`{"id":"chatcmpl-1","usage":{"prompt_tokens":120,"completion_tokens":80,"total_tokens":200}}`)
	tokens, ok := usage.Tokens(body)
	if !ok {
		t.Fatal("ExtractTokens should recognize the OpenAI format")
	}
	if tokens != 200 {
		t.Errorf("tokens = %d, want 200", tokens)
	}
}

func TestTokens_OpenAIShape_NoTotalField(t *testing.T) {
	body := []byte(`{"usage":{"prompt_tokens":50,"completion_tokens":30}}`)
	tokens, ok := usage.Tokens(body)
	if !ok || tokens != 80 {
		t.Fatalf("tokens=%d ok=%v, want 80/true", tokens, ok)
	}
}

func TestTokens_AnthropicShape(t *testing.T) {
	body := []byte(`{"id":"msg_1","usage":{"input_tokens":300,"output_tokens":150}}`)
	tokens, ok := usage.Tokens(body)
	if !ok || tokens != 450 {
		t.Fatalf("tokens=%d ok=%v, want 450/true", tokens, ok)
	}
}

func TestTokens_UnknownShape(t *testing.T) {
	body := []byte(`{"status":"ok","data":[1,2,3]}`)
	if _, ok := usage.Tokens(body); ok {
		t.Error("ExtractTokens should not find usage in a response without that field")
	}
}

func TestTokens_InvalidJSON(t *testing.T) {
	if _, ok := usage.Tokens([]byte("not json")); ok {
		t.Error("ExtractTokens should return ok=false for invalid JSON")
	}
}

func TestTokens_EmptyBody(t *testing.T) {
	if _, ok := usage.Tokens(nil); ok {
		t.Error("ExtractTokens should return ok=false for an empty body")
	}
}

package mcp_test

import (
	"testing"

	"nexus-gateway/internal/mcp"
)

func TestIsMCPMethod_KnownMethods(t *testing.T) {
	for _, m := range []string{mcp.MethodInitialize, mcp.MethodToolsList, mcp.MethodToolsCall, mcp.MethodResourcesList, mcp.MethodResourcesRead, mcp.MethodPromptsList, mcp.MethodPromptsGet, mcp.MethodPing} {
		if !mcp.IsMCPMethod(m) {
			t.Errorf("IsMCPMethod(%q) = false, want true", m)
		}
	}
}

func TestIsMCPMethod_Notifications(t *testing.T) {
	if !mcp.IsMCPMethod("notifications/initialized") {
		t.Error("a method with the notifications/ prefix should be recognized as MCP")
	}
}

func TestIsMCPMethod_UnknownMethod(t *testing.T) {
	if mcp.IsMCPMethod("something/unknown") {
		t.Error("an unknown method should not be recognized as MCP")
	}
}

func TestExtractToolName_ValidToolsCall(t *testing.T) {
	name, ok := mcp.ExtractToolName(mcp.MethodToolsCall, []byte(`{"name":"send_email","arguments":{"to":"x@y.com"}}`))
	if !ok || name != "send_email" {
		t.Fatalf("name=%q ok=%v, want send_email/true", name, ok)
	}
}

func TestExtractToolName_WrongMethod(t *testing.T) {
	if _, ok := mcp.ExtractToolName(mcp.MethodToolsList, []byte(`{"name":"send_email"}`)); ok {
		t.Error("ExtractToolName should return ok=false for a method other than tools/call")
	}
}

func TestExtractToolName_MissingName(t *testing.T) {
	if _, ok := mcp.ExtractToolName(mcp.MethodToolsCall, []byte(`{"arguments":{}}`)); ok {
		t.Error("ExtractToolName should return ok=false without the name field")
	}
}

func TestExtractToolName_EmptyParams(t *testing.T) {
	if _, ok := mcp.ExtractToolName(mcp.MethodToolsCall, nil); ok {
		t.Error("ExtractToolName should return ok=false for empty params")
	}
}

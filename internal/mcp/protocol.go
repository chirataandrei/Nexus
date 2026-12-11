// Package mcp recognizes Model Context Protocol messages. It doesn't
// implement MCP; it only knows enough to tell MCP from plain JSON-RPC and
// to pull the tool name out of a tools/call.
package mcp

import (
	"encoding/json"
	"strings"
)

const (
	MethodInitialize    = "initialize"
	MethodToolsList     = "tools/list"
	MethodToolsCall     = "tools/call"
	MethodResourcesList = "resources/list"
	MethodResourcesRead = "resources/read"
	MethodPromptsList   = "prompts/list"
	MethodPromptsGet    = "prompts/get"
	MethodPing          = "ping"
)

var knownMethods = map[string]bool{
	MethodInitialize:    true,
	MethodToolsList:     true,
	MethodToolsCall:     true,
	MethodResourcesList: true,
	MethodResourcesRead: true,
	MethodPromptsList:   true,
	MethodPromptsGet:    true,
	MethodPing:          true,
}

// IsMCPMethod also accepts any "notifications/..." method.
func IsMCPMethod(method string) bool {
	return knownMethods[method] || (strings.HasPrefix(method, "notifications/") && len(method) > len("notifications/"))
}

// ExtractToolName returns params.name of a tools/call message.
func ExtractToolName(method string, params json.RawMessage) (string, bool) {
	if method != MethodToolsCall || len(params) == 0 {
		return "", false
	}
	var p struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(params, &p); err != nil || p.Name == "" {
		return "", false
	}
	return p.Name, true
}

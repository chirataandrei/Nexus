# MCP support

The gateway recognizes [Model Context Protocol](https://modelcontextprotocol.io) messages on top of plain JSON-RPC. It doesn't implement MCP; it reads enough of each message to know which tool an agent is calling.

## What gets detected

`internal/mcp` knows the standard methods (`initialize`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, `prompts/list`, `prompts/get`, `ping`, and any `notifications/*`). For those, `RequestMeta.Protocol` is `"MCP"` instead of `"JSON-RPC"`, and for `tools/call` the tool name (`params.name`) goes into `RequestMeta.MCPTool`.

The tool name shows up as `mcp_tool` in the stdout log, as `tool` in the ledger, and is used for authorization.

## Per-tool scopes

`required_scope` applies to a whole upstream. `tool_scopes` lets single tools ask for their own scope:

```json
{
  "name": "internal-tools",
  "path_prefix": "/v1/internal",
  "target_url": "http://localhost:9000",
  "required_scope": "tools:internal:invoke",
  "tool_scopes": {
    "read_email": "tools:email:read",
    "send_email": "tools:email:send",
    "delete_email": "tools:email:delete"
  }
}
```

A `tools/call` for a listed tool needs that tool's scope instead of `required_scope`. Once an upstream has `tool_scopes`, a tool that isn't listed is refused with `403`, so list every tool agents may call. To allow one without a permission of its own, map it to the `required_scope`. Other methods, such as `tools/list`, need `required_scope`. An upstream without `tool_scopes` uses `required_scope` for everything.

So an agent whose token only has `tools:email:read` can call `read_email` but gets `401` for `delete_email`, even though both go to the same server.

```bash
curl -X POST localhost:8080/v1/internal/mcp \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"jsonrpc":"2.0","id":"1","method":"tools/call","params":{"name":"read_email","arguments":{}}}'
```

The log line shows `protocol=MCP jsonrpc_method=tools/call mcp_tool=read_email required_scope=tools:email:read`.

## Testing against the real thing

`tests/mcp-e2e` puts the gateway binary between the official MCP Go SDK client and server over Streamable HTTP: initialize, notifications, `tools/list`, `tools/call` and SSE streams. It checks that a tool outside the agent's scopes never reaches the server and that the ledger has the right tool names. Run it with `make test-mcp` (Go 1.25+, separate module).

It caught one real bug: SSE responses were buffered until the upstream closed, which stalled MCP sessions. They're now streamed through, and usage is metered when the stream ends.

## Limits

- Only the HTTP transports pass through, not stdio.
- Only the tool name is inspected, not its arguments.
- An SSE stream is metered from the `usage` fields of its `data:` events. A stream without one isn't metered, though the per-request reservation still applies while it runs.
- An upstream with `tool_scopes` only accepts bodies that are a single JSON object with unambiguous `jsonrpc`, `method`, `id`, `params` and `params.name` fields; anything else gets `400`. Don't mix it with file uploads or other non-JSON endpoints.
- JSON-RPC batches are rejected with `400`. Scopes are checked per call, so a batch could otherwise run tools under the upstream's broader scope.

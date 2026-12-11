# Nexus SDK (Go)

A Go client for the [Nexus gateway](../README.md). It trades the agent's secret for a token, caches it, refreshes it before it expires and attaches it to your requests.

It's a separate module that only uses the standard library and doesn't import the gateway's code.

## Installation

```bash
go get github.com/chirataandrei/Nexus/sdk@latest
```

The module lives in the `sdk/` directory of the repository and is versioned with `sdk/vX.Y.Z` tags (for example `sdk/v0.1.0`). To work against a local checkout instead, add `replace github.com/chirataandrei/Nexus/sdk => /path/to/Nexus/sdk` to your `go.mod`.

## 60-second usage

```go
package main

import (
	"net/http"

	nexussdk "github.com/chirataandrei/Nexus/sdk"
)

func main() {
	client := nexussdk.New(
		"https://nexus.your-company.com", // the gateway's address
		"agent-demo-1",                   // agent_id registered with Nexus
		"the-bootstrap-secret",           // distributed separately, once
		"current-task-1",                 // identifier for the current task
		nexussdk.WithScopes("llm:openai:invoke"),
	)

	req, _ := http.NewRequest(http.MethodPost, "https://nexus.your-company.com/v1/openai/chat/completions", nil)
	resp, err := client.Do(req) // automatically attaches a valid JWT-SVID
	if err != nil {
		panic(err)
	}
	defer resp.Body.Close()
	// ... read resp ...
}
```

Run the full example from `examples/basic`:

```bash
cd sdk
go run ./examples/basic -base-url http://localhost:8080 -agent-id agent-demo-1 -secret "your-secret"
```

## Plugging into an existing SDK (e.g. the OpenAI client)

`Client.HTTPClient()` returns an `*http.Client` that adds the token to every request, so you can pass it to any SDK that accepts one:

```go
nexusClient := nexussdk.New(baseURL, agentID, secret, taskID)

openaiClient := openai.NewClient(
    option.WithBaseURL(baseURL + "/v1/openai"),
    option.WithHTTPClient(nexusClient.HTTPClient()),
)
// every openaiClient.* call goes through Nexus, with identity attached automatically.
```

## API

| Function/method | What it does |
|---|---|
| `nexussdk.New(baseURL, agentID, secret, taskID, opts...)` | Builds the client. |
| `WithScopes(scopes...)` | Explicitly requests a subset of scopes (must be a subset of the agent's `allowed_scopes` in Nexus). |
| `WithTTL(d)` | Requests a specific token TTL (still capped by the server's policy). |
| `WithHTTPClient(c)` | Uses a custom base `*http.Client` (timeouts, proxy, etc.). |
| `client.Token(ctx)` | Returns a valid JWT-SVID, from cache or freshly refreshed. |
| `client.Do(req)` | Executes an HTTP request through Nexus with the token attached. |
| `client.HTTPClient()` | Returns a drop-in `*http.Client` with automatic token attachment. |

## Notes

- Tokens are refreshed 30 seconds before they expire.
- A `Client` is safe to share between goroutines.
- A `Client` is bound to one `(agent_id, task_id)`, because tokens are. Use one client per task.
- The SDK never stores or logs the secret. It only sends it to the gateway's token endpoint.

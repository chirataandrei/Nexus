package proxy

import (
	"fmt"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"

	"nexus-gateway/internal/config"
)

// route is one configured upstream, ready to receive requests.
type route struct {
	prefix        string
	stripPrefix   bool
	name          string
	requiredScope string
	toolScopes    map[string]string
	proxy         *httputil.ReverseProxy
}

func newRoutes(upstreams []config.Upstream, spend SpendRecorder) ([]route, error) {
	routes := make([]route, 0, len(upstreams))
	for _, u := range upstreams {
		target, err := url.Parse(u.TargetURL)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid target_url for upstream %q: %w", u.Name, err)
		}
		keyHeader, keyValue, err := u.Credential()
		if err != nil {
			return nil, err
		}
		routes = append(routes, route{
			prefix:        normalizePrefix(u.PathPrefix),
			stripPrefix:   u.StripPrefix,
			name:          u.Name,
			requiredScope: u.RequiredScope,
			toolScopes:    u.ToolScopes,
			proxy: &httputil.ReverseProxy{
				Rewrite:        rewriteRequest(target, keyHeader, keyValue),
				Transport:      upstreamTransport,
				ErrorHandler:   upstreamErrorHandler(u.Name),
				ModifyResponse: captureSpend(u.Name, u.PricePerThousandTokensUSD, spend),
			},
		})
	}
	// Longest prefix first, so "/v1" doesn't shadow "/v1/openai".
	sort.Slice(routes, func(i, j int) bool {
		return len(routes[i].prefix) > len(routes[j].prefix)
	})
	return routes, nil
}

func matchRoute(routes []route, path string) *route {
	for i := range routes {
		if path == routes[i].prefix || strings.HasPrefix(path, routes[i].prefix+"/") {
			return &routes[i]
		}
	}
	return nil
}

func normalizePrefix(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimSuffix(p, "/")
}

// scopeFor returns the scope a token needs: the tool's own on an upstream
// with tool scopes, else the upstream's. tool is empty for anything but a
// tools/call. listed is false for a tool missing from the tool scopes; no
// token may call it.
func (rt *route) scopeFor(tool string) (scope string, listed bool) {
	if tool == "" || len(rt.toolScopes) == 0 {
		return rt.requiredScope, true
	}
	if scope, ok := rt.toolScopes[tool]; ok {
		return scope, true
	}
	return rt.requiredScope, false
}

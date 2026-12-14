package proxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"

	"nexus-gateway/internal/parser"
	"nexus-gateway/internal/usage"
)

// metaKey is the context key under which forward stores the RequestMeta.
type metaKey struct{}

func requestMetaFromContext(ctx context.Context) (*parser.RequestMeta, bool) {
	meta, ok := ctx.Value(metaKey{}).(*parser.RequestMeta)
	return meta, ok
}

// captureSpend hands the upstream's response body to the spend
// recorder and puts it back unchanged.
func captureSpend(upstreamName string, pricePerKTokens float64, spend SpendRecorder) func(*http.Response) error {
	return func(resp *http.Response) error {
		meta, ok := requestMetaFromContext(resp.Request.Context())
		if !ok || resp.Body == nil {
			return nil
		}

		// Don't buffer SSE streams (MCP Streamable HTTP, LLM streaming):
		// pass them through and meter the usage when they end.
		if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			resp.Body = &spendTeeBody{
				ReadCloser: resp.Body,
				done: func(stream *usage.Stream) {
					if payload, ok := stream.Payload(); ok {
						spend.RecordSpend(resp.Request.Context(), meta, upstreamName, pricePerKTokens, payload)
					}
				},
			}
			return nil
		}

		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return fmt.Errorf("proxy: cannot read upstream %q's response for cost calculation: %w", upstreamName, err)
		}
		resp.Body = io.NopCloser(bytes.NewReader(body))

		spend.RecordSpend(resp.Request.Context(), meta, upstreamName, pricePerKTokens, body)
		return nil
	}
}

// spendTeeBody passes a stream through, collects the usage it reports, and
// calls done once when the stream ends or the client goes away.
type spendTeeBody struct {
	io.ReadCloser
	stream usage.Stream
	once   sync.Once
	done   func(*usage.Stream)
}

func (b *spendTeeBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	_, _ = b.stream.Write(p[:n])
	if err != nil {
		b.finish()
	}
	return n, err
}

func (b *spendTeeBody) Close() error {
	b.finish()
	return b.ReadCloser.Close()
}

func (b *spendTeeBody) finish() { b.once.Do(func() { b.done(&b.stream) }) }

package usage_test

import (
	"fmt"
	"strings"
	"testing"

	"nexus-gateway/internal/usage"
)

func TestStream(t *testing.T) {
	long := strings.Repeat("x", 200_000)
	for _, tc := range []struct {
		name, stream string
		want         int
	}{
		{"openai, last chunk", "data: {\"choices\":[],\"usage\":null}\n\ndata: {\"usage\":{\"prompt_tokens\":30,\"completion_tokens\":12,\"total_tokens\":42}}\n\ndata: [DONE]\n\n", 42},
		{"openai responses", `data: {"type":"response.completed","response":{"text":"` + long + `","usage":{"input_tokens":30,"output_tokens":12,"total_tokens":42,"input_tokens_details":{"cached_tokens":5}}}}` + "\n\n", 42},
		{"anthropic, long answer", "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":300,\"output_tokens\":1}}}\n\n" +
			"data: {\"delta\":\"" + long + "\"}\r\n\r\n" +
			"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":150}}\r\n\r\n", 450},
		{"message as text", "data: {\"message\":\"hi\",\"usage\":{\"total_tokens\":7}}\n", 7},
		{"no final newline", `data: {"usage":{"total_tokens":7}}`, 7},
		{"line over the limit", "data: " + strings.Repeat("x", usage.MaxLineBytes+1) + "\ndata: {\"usage\":{\"total_tokens\":7}}\n", 7},
		{"no usage", "data: {\"delta\":\"hi\"}\n\ndata: [DONE]\n\n", 0},
	} {
		for _, size := range []int{7, 4096, len(tc.stream)} {
			t.Run(fmt.Sprintf("%s/%d", tc.name, size), func(t *testing.T) {
				var u usage.Stream
				for s := tc.stream; s != ""; {
					n := min(size, len(s))
					_, _ = u.Write([]byte(s[:n]))
					s = s[n:]
				}
				body, ok := u.Payload()
				got, _ := usage.Tokens(body)
				if got != tc.want || ok != (tc.want > 0) {
					t.Errorf("tokens = %d (ok=%v), want %d; payload %s", got, ok, tc.want, body)
				}
			})
		}
	}
}

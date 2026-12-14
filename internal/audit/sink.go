// Package audit defines where the proxy reports what it does with each
// request, and the sink that writes it to stdout. The permanent record is
// compliance.Sink.
package audit

import "nexus-gateway/internal/parser"

type Sink interface {
	// RecordRequest runs before the request is forwarded. An error stops
	// it from being forwarded (fail-closed auditing).
	RecordRequest(meta *parser.RequestMeta, upstream string) error
	RecordResponse(meta *parser.RequestMeta, upstream string, statusCode int, durationMS int64)
	RecordRejection(meta *parser.RequestMeta, reason string)
}

type multiSink struct {
	sinks []Sink
}

// Fanout sends every event to each non-nil sink, in order.
func Fanout(sinks ...Sink) Sink {
	nonNil := make([]Sink, 0, len(sinks))
	for _, s := range sinks {
		if s != nil {
			nonNil = append(nonNil, s)
		}
	}
	return &multiSink{sinks: nonNil}
}

// RecordRequest calls every sink even after one fails, so the others
// still see the attempt, and returns the first error.
func (m *multiSink) RecordRequest(meta *parser.RequestMeta, upstream string) error {
	var first error
	for _, s := range m.sinks {
		if err := s.RecordRequest(meta, upstream); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (m *multiSink) RecordResponse(meta *parser.RequestMeta, upstream string, statusCode int, durationMS int64) {
	for _, s := range m.sinks {
		s.RecordResponse(meta, upstream, statusCode, durationMS)
	}
}

func (m *multiSink) RecordRejection(meta *parser.RequestMeta, reason string) {
	for _, s := range m.sinks {
		s.RecordRejection(meta, reason)
	}
}

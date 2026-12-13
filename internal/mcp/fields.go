package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// ExactFields decodes the top-level fields of a JSON object by exact,
// case-sensitive name. encoding/json ignores case and keeps the last
// duplicate, so {"name":"a","Name":"b"} can mean "b" here and "a" to the
// server behind the gateway.
//
// If one of keys appears twice, or under a different case, the fields are
// still returned along with an error. Anything that isn't a single JSON
// object gives nil fields and an error.
func ExactFields(raw []byte, keys ...string) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !utf8.Valid(trimmed) || !json.Valid(trimmed) {
		return nil, errors.New("not a single JSON object")
	}

	fields := make(map[string]json.RawMessage)
	var ambiguous error
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if _, err := dec.Token(); err != nil { // the opening brace
		return nil, err
	}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		name, _ := tok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, err
		}
		for _, key := range keys {
			if !strings.EqualFold(name, key) {
				continue
			}
			if _, dup := fields[key]; dup || name != key {
				ambiguous = fmt.Errorf("ambiguous field %q", key)
			}
		}
		fields[name] = value
	}
	return fields, ambiguous
}

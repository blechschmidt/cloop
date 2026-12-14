package claudeproxy

// bodyfields.go reads the fields a policy decides on out of a request body the
// way the upstream will, or refuses the body (Task 20550).
//
// encoding/json matches an object's keys to a struct's fields without regard
// to case and keeps the last of two keys that match. An upstream written in
// another language reads its own spelling and may keep the first. A body such
// as {"model":"openai/o3-pro","MODEL":"anthropic/claude-opus-5.5"} would then
// be checked as one model and billed as another. So the fields a policy reads
// are taken by their exact names, and a body that names one twice, or under a
// spelling that differs only in case, is refused: no client the relay serves
// sends either.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// errBodyShape is a body that is not one JSON object.
var errBodyShape = errors.New("the request body is not one JSON object")

// policyFields returns the top-level members of body named in names, by their
// exact names. It refuses a body that is not exactly one JSON object, and one
// in which a named field appears twice or a key differs from a named field
// only in case.
func policyFields(body []byte, names ...string) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return nil, errBodyShape
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errBodyShape
	}
	out := make(map[string]json.RawMessage, len(names))
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errBodyShape
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errBodyShape
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, errBodyShape
		}
		for _, name := range names {
			if !strings.EqualFold(key, name) {
				continue
			}
			if key != name {
				return nil, fmt.Errorf("the request names %q as %q; the relay reads it only as %q", name, key, name)
			}
			if _, dup := out[name]; dup {
				return nil, fmt.Errorf("the request names %q twice", name)
			}
			out[name] = raw
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errBodyShape
	}
	// Nothing may follow the object: a second value is a body two parsers
	// can read differently.
	if _, err := dec.Token(); err == nil {
		return nil, errBodyShape
	}
	return out, nil
}

// fieldInto decodes field name of fields into v, leaving v as it is when the
// field is absent or null.
func fieldInto(fields map[string]json.RawMessage, name string, v any) error {
	raw, ok := fields[name]
	if !ok || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("the request's %q is not what the API takes there", name)
	}
	return nil
}

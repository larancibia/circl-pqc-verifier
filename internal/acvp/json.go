package acvp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

const (
	maxGroups      = 256
	maxTests       = 16384
	maxDepth       = 8
	maxFields      = 64
	maxStringBytes = 16 << 10
)

// Check the shape before unmarshaling into slices of large Test or Result
// structs. A small file full of empty objects can otherwise allocate gigabytes.
// Keep extension fields, but reject ambiguous names even in nested objects.
func checkJSON(data []byte) error {
	if !utf8.Valid(data) {
		return fmt.Errorf("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	budget := jsonBudget{dec: dec, tests: maxTests}
	if err := budget.value("", 0); err != nil {
		return fmt.Errorf("JSON near byte %d: %w", dec.InputOffset(), err)
	}
	if len(bytes.TrimSpace(data[dec.InputOffset():])) != 0 {
		return fmt.Errorf("unexpected data after JSON object")
	}
	return nil
}

type jsonBudget struct {
	dec   *json.Decoder
	tests int
}

func (b *jsonBudget) value(field string, depth int) error {
	if depth > maxDepth {
		return fmt.Errorf("nesting exceeds %d levels", maxDepth)
	}
	tok, err := b.dec.Token()
	if err != nil {
		return err
	}
	if depth == 0 && tok != json.Delim('{') {
		return fmt.Errorf("expected a JSON object")
	}
	switch v := tok.(type) {
	case nil:
		return fmt.Errorf("unexpected null")
	case string:
		if len(v) > maxStringBytes {
			return fmt.Errorf("string exceeds %d bytes", maxStringBytes)
		}
		if strings.ContainsRune(v, utf8.RuneError) {
			return fmt.Errorf("invalid Unicode or replacement character")
		}
	case json.Number:
		if len(v) > 20 {
			return fmt.Errorf("number too long")
		}
	case json.Delim:
		if v == '{' {
			if err := b.object(depth); err != nil {
				return err
			}
		} else {
			for count := 0; b.dec.More(); count++ {
				if field == "testgroups" && count >= maxGroups {
					return fmt.Errorf("more than %d groups", maxGroups)
				}
				if field == "tests" {
					if b.tests == 0 {
						return fmt.Errorf("more than %d tests", maxTests)
					}
					b.tests--
				}
				if err := b.value("", depth+1); err != nil {
					return err
				}
			}
		}
		_, err := b.dec.Token() // Closing delimiter.
		return err
	}
	return nil
}

func (b *jsonBudget) object(depth int) error {
	seen := make(map[string]bool)
	for b.dec.More() {
		key, err := b.dec.Token()
		if err != nil {
			return err
		}
		name, ok := key.(string)
		if !ok || len(name) == 0 || len(name) > 64 || strings.ContainsRune(name, utf8.RuneError) {
			return fmt.Errorf("invalid field name")
		}
		// Include Unicode aliases of ASCII letters accepted by encoding/json.
		folded := strings.ToLower(strings.ToUpper(name))
		if seen[folded] {
			return fmt.Errorf("duplicate field %q", name)
		}
		if len(seen) >= maxFields {
			return fmt.Errorf("object exceeds %d fields", maxFields)
		}
		seen[folded] = true
		if err := b.value(folded, depth+1); err != nil {
			return err
		}
	}
	return nil
}

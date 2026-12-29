package source

import (
	"encoding/json"
	"fmt"
)

// parseNames decodes a JSON array of hostnames, the reply format of several
// sources.
func parseNames(b []byte, src string) ([]Finding, error) {
	var names []string
	if err := json.Unmarshal(b, &names); err != nil {
		return nil, fmt.Errorf("%s: decode: %w", src, err)
	}
	out := make([]Finding, 0, len(names))
	for _, n := range names {
		out = append(out, Finding{Name: n, Source: src})
	}
	return out, nil
}

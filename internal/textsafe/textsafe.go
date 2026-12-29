// Package textsafe neutralises untrusted remote strings (RDAP fields, TXT
// records, certificate issuers) before they reach a terminal or file.
package textsafe

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Clean removes C0/C1 control characters (which carry terminal escape
// sequences), bidi overrides that can visually reorder text, and invalid
// UTF-8. Tabs and newlines become single spaces. The result is capped at
// max runes (0 means no cap).
func Clean(s string, max int) string {
	var b strings.Builder
	b.Grow(len(s))
	n := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size <= 1 {
			continue
		}
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			r = ' '
		case unicode.IsControl(r), isBidi(r), r == '\u00ad':
			continue
		}
		if max > 0 && n >= max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func isBidi(r rune) bool {
	return (r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069') ||
		r == '\u200e' || r == '\u200f' || r == '\u061c'
}

// CSVCell additionally defuses spreadsheet formula injection by prefixing
// cells that start with a formula trigger. Plain numbers such as "-5" are
// left alone because spreadsheets read them as values, not formulas.
func CSVCell(s string) string {
	s = Clean(s, 0)
	if s == "" || !strings.ContainsRune("=+-@", rune(s[0])) {
		return s
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil && s[0] != '=' && s[0] != '@' {
		return s
	}
	return "'" + s
}

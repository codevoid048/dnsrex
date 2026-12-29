package textsafe

import "testing"

func TestClean(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{"a\x1b[31mred\x1b[0m", "a[31mred[0m"},
		{"title\x1b]0;pwn\x07", "title]0;pwn"},
		{"line1\nline2\ttab", "line1 line2 tab"},
		{"c1\u009bcontrol", "c1control"},
		{"bidi\u202eevil\u202c", "bidievil"},
		{"bad\xffutf8", "badutf8"},
		{"Ünïcødé ok", "Ünïcødé ok"},
	}
	for _, c := range cases {
		if got := Clean(c.in, 0); got != c.want {
			t.Errorf("Clean(%q) = %q want %q", c.in, got, c.want)
		}
	}
	if got := Clean("abcdef", 3); got != "abc…" {
		t.Errorf("cap: %q", got)
	}
}

func TestCSVCell(t *testing.T) {
	for in, want := range map[string]string{
		"=HYPERLINK(1)": "'=HYPERLINK(1)",
		"+cmd|calc":     "'+cmd|calc",
		"-2":            "-2",
		"-2+3":          "'-2+3",
		"+1e3":          "+1e3",
		"@SUM":          "'@SUM",
		"www.x.com":     "www.x.com",
	} {
		if got := CSVCell(in); got != want {
			t.Errorf("CSVCell(%q) = %q want %q", in, got, want)
		}
	}
}

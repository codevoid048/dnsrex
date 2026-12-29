package target

import (
	"slices"
	"strings"
	"testing"
)

func TestParseInput(t *testing.T) {
	ok := []struct{ in, name, reg string }{
		{"example.com", "example.com", "example.com"},
		{"  Example.COM.  ", "example.com", "example.com"},
		{"api.example.co.uk", "api.example.co.uk", "example.co.uk"},
		{"bücher.de", "xn--bcher-kva.de", "xn--bcher-kva.de"},
	}
	for _, c := range ok {
		d, err := ParseInput(c.in)
		if err != nil {
			t.Errorf("ParseInput(%q) unexpected error: %v", c.in, err)
			continue
		}
		if d.Name != c.name || d.Registrable != c.reg {
			t.Errorf("ParseInput(%q) = %+v, want name %s reg %s", c.in, d, c.name, c.reg)
		}
	}
	bad := []string{
		"", "com", "co.uk", "localhost", "1.2.3.4", "::1",
		"https://example.com", "example.com/path", "example.com:443",
		"user@example.com", "exa mple.com", "-bad.com", "a..b.com",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("abcdefghi.", 26) + "com",
	}
	for _, in := range bad {
		if d, err := ParseInput(in); err == nil {
			t.Errorf("ParseInput(%q) = %+v, want error", in, d)
		}
	}
}

func TestNormaliseFound(t *testing.T) {
	cases := []struct {
		in   string
		want Found
		ok   bool
	}{
		{"WWW.Example.com.", Found{Name: "www.example.com"}, true},
		{"*.dev.example.com", Found{Name: "dev.example.com", Wildcard: true}, true},
		{"_dmarc.example.com", Found{Name: "_dmarc.example.com"}, true},
		{"münchen.example.com", Found{Name: "xn--mnchen-3ya.example.com"}, true},
		{"foo@example.com", Found{}, false},
		{"*.*.example.com", Found{}, false},
		{"bad\x1b[31m.example.com", Found{}, false},
		{"a b.example.com", Found{}, false},
		{"", Found{}, false},
		{"*.", Found{}, false},
	}
	for _, c := range cases {
		got, ok := NormaliseFound(c.in)
		if ok != c.ok || got != c.want {
			t.Errorf("NormaliseFound(%q) = %+v,%v want %+v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestInScope(t *testing.T) {
	cases := []struct {
		name, root string
		want       bool
	}{
		{"example.com", "example.com", true},
		{"a.example.com", "example.com", true},
		{"a.b.example.com", "example.com", true},
		{"badexample.com", "example.com", false},
		{"example.com.evil.org", "example.com", false},
		{"example.org", "example.com", false},
		{"com", "example.com", false},
	}
	for _, c := range cases {
		if got := InScope(c.name, c.root); got != c.want {
			t.Errorf("InScope(%q,%q) = %v want %v", c.name, c.root, got, c.want)
		}
	}
}

func TestParents(t *testing.T) {
	got := Parents("a.b.c.example.com", "example.com")
	want := []string{"b.c.example.com", "c.example.com", "example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("Parents = %v want %v", got, want)
	}
	if p := Parents("example.com", "example.com"); p != nil {
		t.Errorf("Parents(root) = %v want nil", p)
	}
	if p := Parents("x.other.org", "example.com"); p != nil {
		t.Errorf("Parents(out of scope) = %v want nil", p)
	}
}

package source

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/codevoid048/dnsrex/internal/fetch"
)

func read(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func names(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Name)
	}
	return out
}

func TestParseCrtSh(t *testing.T) {
	got, err := ParseCrtSh(read(t, "crtsh.json"))
	if err != nil {
		t.Fatal(err)
	}
	n := names(got)
	// Multi-line name_value is split; raw values are passed through
	// untouched for the engine to normalise and scope check.
	for _, want := range []string{"*.dev.hackerone.com", "WWW.HackerOne.com", "evil.example.org", "foo@hackerone.com", "www.hackerone.com"} {
		if !slices.Contains(n, want) {
			t.Errorf("missing %q in %v", want, n)
		}
	}
	for _, f := range got {
		if f.Source != "crtsh" || f.Cert == nil {
			t.Fatalf("bad finding %+v", f)
		}
	}
	if got[0].Cert.NotAfter.IsZero() {
		t.Error("not_after not parsed")
	}
	if _, err := ParseCrtSh([]byte("<html>502</html>")); err == nil {
		t.Error("HTML error page must not parse")
	}
}

func TestParseCertSpotter(t *testing.T) {
	got, last, err := ParseCertSpotter(read(t, "certspotter.json"))
	if err != nil {
		t.Fatal(err)
	}
	if last == "" || len(got) == 0 {
		t.Fatalf("last=%q findings=%d", last, len(got))
	}
	if !slices.Contains(names(got), "api.hackerone.com") {
		t.Errorf("api.hackerone.com missing: %v", names(got))
	}
	empty, last, err := ParseCertSpotter([]byte("[]"))
	if err != nil || len(empty) != 0 || last != "" {
		t.Fatalf("empty page: %v %q %v", empty, last, err)
	}
}

func TestCertSpotterPagination(t *testing.T) {
	pages := map[string]string{
		"":  `[{"id":"1","dns_names":["a.example.com"]},{"id":"2","dns_names":["b.example.com"]}]`,
		"2": `[{"id":"3","dns_names":["c.example.com"]}]`,
		"3": `[]`,
	}
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.Write([]byte(pages[r.URL.Query().Get("after")]))
	}))
	defer srv.Close()
	c := fetch.New(fetch.Options{Allow: func(ip netip.Addr) bool { return ip.IsLoopback() }})
	s := &CertSpotter{Client: c, APIKey: "k", BaseURL: srv.URL}
	var got []string
	if err := s.Run(context.Background(), "example.com", func(f Finding) { got = append(got, f.Name) }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"a.example.com", "b.example.com", "c.example.com"}) {
		t.Fatalf("got %v", got)
	}
	if auth != "Bearer k" {
		t.Fatalf("auth header %q", auth)
	}
}

func TestParseShodanCT(t *testing.T) {
	got, err := ParseShodanCT(read(t, "shodanct.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 11 || got[0].Source != "shodan-ct" {
		t.Fatalf("got %d findings: %+v", len(got), got)
	}
}

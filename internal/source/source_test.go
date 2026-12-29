package source

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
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

// serve answers every request with body and records the last request.
func serve(t *testing.T, body string) (*httptest.Server, *http.Request, *[]byte) {
	t.Helper()
	last := new(http.Request)
	var sent []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*last = *r.Clone(context.Background())
		sent, _ = io.ReadAll(r.Body)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, last, &sent
}

func loopbackClient() *fetch.Client {
	return fetch.New(fetch.Options{Allow: func(ip netip.Addr) bool { return ip.IsLoopback() }})
}

func run(t *testing.T, s Source, domain string) []string {
	t.Helper()
	var got []string
	if err := s.Run(context.Background(), domain, func(f Finding) {
		if f.Source != s.Name() {
			t.Errorf("finding from %q tagged %q", s.Name(), f.Source)
		}
		got = append(got, f.Name)
	}); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestParseWayback(t *testing.T) {
	got := names(ParseWayback(read(t, "wayback.txt")))
	want := []string{"zonetransfer.me", "www.zonetransfer.me", "office.zonetransfer.me", "staging.zonetransfer.me", "testing.zonetransfer.me"}
	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %s in %v", w, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("each host once, got %v", got)
	}
	odd := ParseWayback([]byte("HTTP://Dev.Example.com:8080/x\nhttp://[::1\n\nexample.com/path\nhttps://user@api.example.com/\n"))
	if !slices.Equal(names(odd), []string{"dev.example.com", "example.com", "api.example.com"}) {
		t.Errorf("odd lines: %v", names(odd))
	}
}

func TestWaybackRequest(t *testing.T) {
	srv, last, _ := serve(t, "http://a.example.com/\nhttp://b.example.com/x\n")
	got := run(t, &Wayback{Client: loopbackClient(), BaseURL: srv.URL, Limit: 10}, "example.com")
	q := last.URL.Query()
	if q.Get("url") != "*.example.com/*" || q.Get("fl") != "original" || q.Get("collapse") != "urlkey" || q.Get("limit") != "10" {
		t.Errorf("query %v", q)
	}
	if !slices.Equal(got, []string{"a.example.com", "b.example.com"}) {
		t.Errorf("got %v", got)
	}
}

func TestParseHackerTarget(t *testing.T) {
	got, err := ParseHackerTarget(read(t, "hackertarget.txt"))
	if err != nil || len(got) != 8 || !slices.Contains(names(got), "api.hackerone.com") {
		t.Fatalf("got %v %v", names(got), err)
	}
	if got, err := ParseHackerTarget([]byte("error invalid host\n")); err != nil || len(got) != 0 {
		t.Errorf("no data should be an empty result: %v %v", got, err)
	}
	for _, body := range []string{"API count exceeded - Increase Quota with Membership", "error check your search parameter", "<html><body>502</body></html>"} {
		if _, err := ParseHackerTarget([]byte(body)); err == nil {
			t.Errorf("%q should be an error", body)
		}
	}
	_, err = ParseHackerTarget([]byte("error \x1b[31mred\x1b]0;title\x07"))
	if err == nil || strings.ContainsAny(err.Error(), "\x1b\x07") {
		t.Errorf("error text must be cleaned: %q", err)
	}
}

func TestHackerTargetKey(t *testing.T) {
	srv, last, _ := serve(t, "a.example.com,192.0.2.1\n")
	run(t, &HackerTarget{Client: loopbackClient(), BaseURL: srv.URL}, "example.com")
	if q := last.URL.Query(); q.Get("q") != "example.com" || q.Has("apikey") {
		t.Errorf("without key: %v", q)
	}
	run(t, &HackerTarget{Client: loopbackClient(), BaseURL: srv.URL, APIKey: "k1"}, "example.com")
	if q := last.URL.Query(); q.Get("apikey") != "k1" {
		t.Errorf("with key: %v", q)
	}
}

func TestAnubis(t *testing.T) {
	srv, last, _ := serve(t, string(read(t, "anubis.json")))
	got := run(t, &Anubis{Client: loopbackClient(), BaseURL: srv.URL + "/anubis/subdomains/"}, "hackerone.com")
	if last.URL.Path != "/anubis/subdomains/hackerone.com" || !slices.Contains(got, "api.hackerone.com") {
		t.Errorf("path %s, got %v", last.URL.Path, got)
	}
	bad, _, _ := serve(t, "<html>busy</html>")
	if err := (&Anubis{Client: loopbackClient(), BaseURL: bad.URL + "/"}).Run(context.Background(), "example.com", func(Finding) {}); err == nil {
		t.Error("HTML reply must be an error")
	}
}

func TestSubdomainCenter(t *testing.T) {
	srv, last, _ := serve(t, string(read(t, "subdomaincenter.json")))
	got := run(t, &SubdomainCenter{Client: loopbackClient(), BaseURL: srv.URL + "/"}, "example.com")
	if q := last.URL.Query(); q.Get("domain") != "example.com" || q.Get("engine") != "cuttlefish" {
		t.Errorf("query %v", q)
	}
	if !slices.Equal(got, []string{"api.example.com", "www.example.com", "Mail.Example.com"}) {
		t.Errorf("got %v", got)
	}
}

func TestParseTHC(t *testing.T) {
	got, next, err := ParseTHC(read(t, "thc.json"))
	if err != nil || len(got) != 5 || next == "" {
		t.Fatalf("got %v next %q err %v", names(got), next, err)
	}
}

func TestTHCPagination(t *testing.T) {
	pages := map[string]string{
		"":   `{"domains":[{"domain":"a.example.com"},{"domain":"b.example.com"}],"next_page_state":"p2"}`,
		"p2": `{"domains":[{"domain":"c.example.com"}],"next_page_state":""}`,
	}
	var reqs []thcRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req thcRequest
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		reqs = append(reqs, req)
		w.Write([]byte(pages[req.PageState]))
	}))
	defer srv.Close()
	got := run(t, &THC{Client: loopbackClient(), BaseURL: srv.URL}, "example.com")
	if !slices.Equal(got, []string{"a.example.com", "b.example.com", "c.example.com"}) {
		t.Fatalf("got %v", got)
	}
	if len(reqs) != 2 || reqs[0].Domain != "example.com" || reqs[1].PageState != "p2" || reqs[0].Limit != 1000 {
		t.Fatalf("requests %+v", reqs)
	}

	// A server that always offers another page stops at MaxPages.
	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req thcRequest
		json.NewDecoder(r.Body).Decode(&req)
		w.Write([]byte(`{"domains":[{"domain":"x.example.com"}],"next_page_state":"n` + req.PageState + `"}`))
	}))
	defer loop.Close()
	if n := len(run(t, &THC{Client: loopbackClient(), BaseURL: loop.URL, MaxPages: 3}, "example.com")); n != 3 {
		t.Errorf("MaxPages 3 gave %d pages", n)
	}
}

func TestDefaultSources(t *testing.T) {
	var got []string
	for _, s := range Default(loopbackClient(), Keys{}) {
		got = append(got, s.Name())
	}
	want := []string{"crtsh", "certspotter", "shodan-ct", "wayback", "hackertarget", "anubis", "subdomain-center", "thc"}
	if !slices.Equal(got, want) {
		t.Errorf("sources %v, want %v", got, want)
	}
}

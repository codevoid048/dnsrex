package resolve

import (
	"context"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/dnstest"
)

func testZone() dnstest.Zone {
	return dnstest.Zone{
		A: map[string][]string{
			"example.test":           {"192.0.2.10"},
			"www.example.test":       {"192.0.2.11"},
			"*.wild.example.test":    {"192.0.2.50"},
			"wild.example.test":      {"192.0.2.49"},
			"real.wild.example.test": {"192.0.2.77"},
			"edge.cdn.test":          {"192.0.2.90"},
		},
		AAAA: map[string][]string{
			"www.example.test": {"2001:db8::11"},
		},
		CNAME: map[string]string{
			"shop.example.test":    "edge.cdn.test",
			"old.example.test":     "gone.cdn.test",
			"*.cname.example.test": "edge.cdn.test",
			"cname.example.test":   "edge.cdn.test",
		},
	}
}

func newResolver(t *testing.T, z dnstest.Zone) *Resolver {
	t.Helper()
	srv := dnstest.Start(t, z)
	r, err := New(Options{Servers: []string{srv.Addr}, Timeout: time.Second, Attempts: 2, QPS: 10000})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLookupHost(t *testing.T) {
	r := newResolver(t, testZone())
	ctx := context.Background()

	h := r.LookupHost(ctx, "www.example.test")
	if h.Status != StatusResolved || len(h.IPv4) != 1 || len(h.IPv6) != 1 {
		t.Errorf("www: %+v", h)
	}
	h = r.LookupHost(ctx, "shop.example.test")
	if h.Status != StatusResolved || len(h.CNAMEs) != 1 || h.CNAMEs[0] != "edge.cdn.test" {
		t.Errorf("shop: %+v", h)
	}
	h = r.LookupHost(ctx, "nope.example.test")
	if h.Status != StatusNXDomain || h.Dangling {
		t.Errorf("nope: %+v", h)
	}
	h = r.LookupHost(ctx, "old.example.test")
	if h.Status != StatusNXDomain || !h.Dangling || h.CNAMEs[0] != "gone.cdn.test" {
		t.Errorf("dangling: %+v", h)
	}
}

func TestLookupHostTimeout(t *testing.T) {
	// Nothing listens on this port; queries time out.
	r, err := New(Options{Servers: []string{"127.0.0.1:9"}, Timeout: 100 * time.Millisecond, Attempts: 1, QPS: 1000})
	if err != nil {
		t.Fatal(err)
	}
	h := r.LookupHost(context.Background(), "x.example.test")
	if h.Status != StatusTimeout && h.Status != StatusError {
		t.Errorf("got %+v", h)
	}
}

func TestWildcard(t *testing.T) {
	r := newResolver(t, testZone())
	ctx := context.Background()
	w := NewWildcard(r, "example.test")

	cases := []struct {
		name string
		want string
	}{
		{"www.example.test", ""},                          // no wildcard at apex
		{"junk.wild.example.test", "*.wild.example.test"}, // answer equals wildcard
		{"a.b.wild.example.test", "*.wild.example.test"},  // multi-level below wildcard
		{"real.wild.example.test", ""},                    // distinct answer, real host
		{"x.cname.example.test", "*.cname.example.test"},  // wildcard via CNAME
	}
	for _, c := range cases {
		h := r.LookupHost(ctx, c.name)
		got, _ := w.Match(ctx, c.name, h)
		if got != c.want {
			t.Errorf("Match(%s) = %q want %q (host %+v)", c.name, got, c.want, h)
		}
	}
	active := w.Active()
	if len(active) != 2 {
		t.Errorf("Active() = %v", active)
	}
}

func TestLookupDomain(t *testing.T) {
	z := testZone()
	z.TXT = map[string][]string{
		"example.test":        {"v=spf1 -all", "evil\x1b[2Jtext"},
		"_dmarc.example.test": {"v=DMARC1; p=reject"},
	}
	z.MX = map[string][]string{"example.test": {"mx.example.test"}}
	z.NS = map[string][]string{"example.test": {"ns1.example.test"}}
	r := newResolver(t, z)
	d := r.LookupDomain(context.Background(), "example.test")
	if len(d.A) != 1 || len(d.MX) != 1 || d.MX[0].Host != "mx.example.test" || len(d.NS) != 1 {
		t.Errorf("records: %+v", d)
	}
	if len(d.DMARC) != 1 || len(d.TXT) != 2 {
		t.Errorf("txt: %+v", d)
	}
	for _, txt := range d.TXT {
		for _, c := range txt {
			if c < 0x20 {
				t.Errorf("control character survived in TXT %q", txt)
			}
		}
	}
}

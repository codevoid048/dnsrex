package asn

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/dnstest"
	"github.com/codevoid048/dnsrex/internal/resolve"
)

func TestOriginQuery(t *testing.T) {
	cases := map[string]string{
		"172.64.151.42":        "42.151.64.172.origin.asn.cymru.com",
		"::ffff:8.8.4.4":       "4.4.8.8.origin.asn.cymru.com",
		"2001:db8::1":          "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.origin6.asn.cymru.com",
		"2606:4700::6810:6334": "4.3.3.6.0.1.8.6.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.7.4.6.0.6.2.origin6.asn.cymru.com",
	}
	for in, want := range cases {
		if got := OriginQuery(netip.MustParseAddr(in)); got != want {
			t.Errorf("OriginQuery(%s) = %s\nwant %s", in, got, want)
		}
	}
}

func TestParse(t *testing.T) {
	in, err := ParseOrigin("13335 209242 | 172.64.151.0/24 | US | arin | 2015-02-25")
	if err != nil || in.ASN != 13335 || in.Prefix != "172.64.151.0/24" || in.Country != "US" || in.Registry != "arin" {
		t.Fatalf("got %+v %v", in, err)
	}
	if _, err := ParseOrigin("garbage"); err == nil {
		t.Error("garbage parsed")
	}
	if _, err := ParseOrigin("x | 1.2.3.0/24 | US | arin"); err == nil {
		t.Error("non-numeric ASN parsed")
	}
	if org := ParseASName("13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"); org != "CLOUDFLARENET - Cloudflare, Inc., US" {
		t.Errorf("org = %q", org)
	}
	if org := ParseASName("1 | US | arin | 2010 | Evil\x1b[31m Org"); org != "Evil[31m Org" {
		t.Errorf("org not sanitised: %q", org)
	}
}

func TestLabel(t *testing.T) {
	if l := (&Info{ASN: 13335, Name: "Cloudflare"}).Label(); l != "Cloudflare" {
		t.Error(l)
	}
	if l := (&Info{ASN: 64500, Org: "EXAMPLE-NET - Example Ltd, GB"}).Label(); l != "EXAMPLE-NET" {
		t.Error(l)
	}
	if l := (&Info{ASN: 64500}).Label(); l != "AS64500" {
		t.Error(l)
	}
}

func TestCymruLookupCaches(t *testing.T) {
	srv := dnstest.Start(t, dnstest.Zone{TXT: map[string][]string{
		"42.151.64.172.origin.asn.cymru.com": {"13335 | 172.64.151.0/24 | US | arin | 2015-02-25"},
		"as13335.asn.cymru.com":              {"13335 | US | arin | 2010-07-14 | CLOUDFLARENET - Cloudflare, Inc., US"},
	}})
	r, err := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 1000})
	if err != nil {
		t.Fatal(err)
	}
	c := NewCymru(r)
	for i := 0; i < 5; i++ {
		in, err := c.Lookup(context.Background(), netip.MustParseAddr("172.64.151.42"))
		if err != nil || in.ASN != 13335 || in.Name != "Cloudflare" || in.Org == "" || in.IP != "172.64.151.42" {
			t.Fatalf("lookup: %+v %v", in, err)
		}
	}
	if q := srv.Queries(); q != 2 {
		t.Errorf("DNS queries = %d, want 2 (one origin, one AS name)", q)
	}
	if _, err := c.Lookup(context.Background(), netip.MustParseAddr("192.0.2.1")); err == nil {
		t.Error("unannounced address should fail")
	}
}

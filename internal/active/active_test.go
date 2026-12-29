package active

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/dnstest"
	"github.com/codevoid048/dnsrex/internal/resolve"
)

func TestBuiltinWordlist(t *testing.T) {
	w := Builtin()
	if w.Len() < 19000 {
		t.Fatalf("built-in has %d words", w.Len())
	}
	var first []string
	bad := 0
	_ = w.Each(func(s string) bool {
		if len(first) < 3 {
			first = append(first, s)
		}
		if !ValidWord(s) {
			bad++
		}
		return true
	})
	if bad > 0 || !slices.Equal(first, []string{"www", "mail", "ns2"}) {
		t.Errorf("bad %d first %v", bad, first)
	}
	if BuiltinTop(1000).Len() != 1000 {
		t.Error("BuiltinTop")
	}
}

func TestFromFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "w.txt")
	os.WriteFile(p, []byte("API\n  dev \n-bad\nok.two\nunder_score\n\n"+strings.Repeat("x", 300)+"\nzz\n"), 0o600)
	w, err := FromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	_ = w.Each(func(s string) bool { got = append(got, s); return true })
	if !slices.Equal(got, []string{"api", "dev", "ok.two", "zz"}) || w.Len() != 4 {
		t.Fatalf("got %v len %d", got, w.Len())
	}
	os.WriteFile(p, []byte("-\n_\n"), 0o600)
	if _, err := FromFile(p); err == nil {
		t.Error("list without valid words accepted")
	}
	if _, err := FromFile(dir); err == nil {
		t.Error("directory accepted")
	}
}

func TestPermute(t *testing.T) {
	seeds := []string{"api1.example.com", "dev-api.example.com", "web01.eu.example.com", "shop-cart.example.com", "shop-pay.example.com", "other.org"}
	got := Permute(seeds, "example.com", PermuteOptions{Known: func(n string) bool { return n == "api2.example.com" }})
	has := func(n string) bool { return slices.Contains(got, n) }
	for _, want := range []string{
		"api3.example.com", "api0.example.com", // number steps
		"web02.eu.example.com",                            // padding kept, deeper level
		"staging-api.example.com", "test-api.example.com", // environment swap
		"shop-cart-dev.example.com", "api1-shop.example.com", // mined word "shop" plus affixes
		"dev.api1.example.com", // new label
	} {
		if !has(want) {
			t.Errorf("missing %s", want)
		}
	}
	if has("api2.example.com") {
		t.Error("known name emitted")
	}
	for _, n := range got {
		if !strings.HasSuffix(n, ".example.com") || len(n) > 253 {
			t.Fatalf("out of scope or too long: %s", n)
		}
		for _, l := range strings.Split(n, ".") {
			if !validLabel(l) {
				t.Fatalf("invalid label in %s", n)
			}
		}
	}
	// Deterministic, capped, and ordered by expected yield.
	again := Permute(seeds, "example.com", PermuteOptions{})
	capped := Permute(seeds, "example.com", PermuteOptions{Max: 5})
	if len(capped) != 5 || !slices.Equal(capped, again[:5]) || capped[0] != "api0.example.com" {
		t.Errorf("capped = %v", capped)
	}
}

func resolver(t *testing.T, addr string) *resolve.Resolver {
	r, err := resolve.New(resolve.Options{Servers: []string{addr}, Timeout: time.Second, QPS: 10000})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestExistsAndLyingResolver(t *testing.T) {
	honest := dnstest.Start(t, dnstest.Zone{
		A:     map[string][]string{"www.example.com": {"192.0.2.1"}},
		CNAME: map[string]string{"cdn.example.com": "edge.example.net"},
		TXT:   map[string][]string{"txt.example.com": {"x"}},
	})
	r := resolver(t, honest.Addr)
	ctx := context.Background()
	for name, want := range map[string]bool{"www.example.com": true, "cdn.example.com": true, "txt.example.com": false, "nope.example.com": false} {
		if got, err := Exists(ctx, r, name); got != want || err != nil {
			t.Errorf("Exists(%s) = %v %v", name, got, err)
		}
	}
	if lies, _ := ResolverLies(ctx, r); lies {
		t.Error("honest resolver flagged")
	}
	liar := dnstest.Start(t, dnstest.Zone{LieNXDom: "198.51.100.7"})
	if lies, name := ResolverLies(ctx, resolver(t, liar.Addr)); !lies || name == "" {
		t.Error("lying resolver not detected")
	}
}

func zone(denial string, axfr bool) dnstest.Zone {
	return dnstest.Zone{
		Apex:   "example.com",
		A:      map[string][]string{"example.com": {"192.0.2.1"}, "www.example.com": {"192.0.2.2"}, "vpn.example.com": {"192.0.2.3"}, "a.b.example.com": {"192.0.2.4"}},
		TXT:    map[string][]string{"_dmarc.example.com": {"v=DMARC1"}},
		AXFR:   axfr,
		Denial: denial,
	}
}

func loopbackOnly(ip netip.Addr) bool { return ip.IsLoopback() }

func TestZoneTransferAndNSECWalk(t *testing.T) {
	srv := dnstest.Start(t, zone("nsec", true))
	got := map[string][]string{}
	info := Zone(context.Background(), "example.com", ZoneOptions{Servers: []string{srv.Addr}, Allow: loopbackOnly, Timeout: time.Second},
		func(name, tech string) { got[tech] = append(got[tech], name) })
	if len(info.Nameservers) != 1 || info.Nameservers[0].AXFR != AXFRAllowed || info.Nameservers[0].Records == 0 {
		t.Fatalf("axfr: %+v", info.Nameservers)
	}
	for _, n := range []string{"vpn.example.com", "a.b.example.com", "_dmarc.example.com"} {
		if !slices.Contains(got["axfr"], n) {
			t.Errorf("axfr missing %s: %v", n, got["axfr"])
		}
	}
	if info.Denial != DenialNSEC || !info.Walkable || info.WalkNote != "complete" {
		t.Fatalf("nsec: %+v", info)
	}
	slices.Sort(got["nsec"])
	if !slices.Equal(got["nsec"], []string{"_dmarc.example.com", "a.b.example.com", "vpn.example.com", "www.example.com"}) {
		t.Errorf("walk = %v", got["nsec"])
	}
}

func TestZoneRefusedCompactAndNSEC3(t *testing.T) {
	for _, c := range []struct {
		denial, want string
		walk         bool
	}{{"compact", DenialCompact, false}, {"nsec3", DenialNSEC3, false}, {"", DenialNone, false}} {
		srv := dnstest.Start(t, zone(c.denial, false))
		n := 0
		info := Zone(context.Background(), "example.com", ZoneOptions{Servers: []string{srv.Addr}, Allow: loopbackOnly, Timeout: time.Second},
			func(string, string) { n++ })
		if info.Nameservers[0].AXFR != AXFRRefused || info.Denial != c.want || info.Walkable != c.walk || n != 0 {
			t.Errorf("%s: %+v found %d", c.denial, info, n)
		}
		if c.want == DenialNSEC3 && (info.NSEC3 == nil || !info.NSEC3.OptOut) {
			t.Errorf("nsec3 params: %+v", info.NSEC3)
		}
	}
}

func TestZoneBlocksPrivateNameservers(t *testing.T) {
	srv := dnstest.Start(t, zone("nsec", true))
	n := 0
	info := Zone(context.Background(), "example.com", ZoneOptions{Servers: []string{srv.Addr}, Timeout: time.Second}, // default policy blocks loopback
		func(string, string) { n++ })
	if n != 0 || info.Nameservers[0].AXFR != AXFRBlocked || srv.Queries() != 0 {
		t.Fatalf("contacted a blocked nameserver: %+v queries %d", info, srv.Queries())
	}
}

func TestCheckAnswers(t *testing.T) {
	srv := dnstest.Start(t, dnstest.Zone{A: map[string][]string{"a.b.example.test": {"192.0.2.1"}}, ENT: true,
		Flaky: map[string]int{"sf.example.test": 100}})
	r, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	ctx := context.Background()
	for name, want := range map[string]Answer{"a.b.example.test": Found, "b.example.test": NodeOnly, "zz.example.test": Missing} {
		if got, err := Check(ctx, r, name); got != want || err != nil {
			t.Errorf("%s = %v %v, want %v", name, got, err, want)
		}
	}
	if _, err := Check(ctx, r, "sf.example.test"); err == nil {
		t.Error("SERVFAIL should be a failed lookup")
	}
	if FakesNoData(ctx, r, "example.test") {
		t.Error("RFC compliant zone flagged as faking NODATA")
	}
	lying := dnstest.Start(t, dnstest.Zone{A: map[string][]string{"example.test": {"192.0.2.1"}}, Apex: "example.test", Denial: "compact"})
	r2, _ := resolve.New(resolve.Options{Servers: []string{lying.Addr}, Timeout: time.Second, QPS: 10000})
	if !FakesNoData(ctx, r2, "example.test") {
		t.Error("compact denial without NXNAME should be flagged")
	}
	// Cloudflare style: NOERROR for missing names, but marked with NXNAME.
	cf := dnstest.Start(t, dnstest.Zone{A: map[string][]string{"a.b.example.test": {"192.0.2.1"}}, Apex: "example.test", Denial: "compact-nxname", ENT: true})
	r3, _ := resolve.New(resolve.Options{Servers: []string{cf.Addr}, Timeout: time.Second, QPS: 10000})
	if FakesNoData(ctx, r3, "example.test") {
		t.Error("NXNAME marked zone flagged as faking")
	}
	if a, _ := Check(ctx, r3, "b.example.test"); a != NodeOnly {
		t.Errorf("empty node on NXNAME zone = %v", a)
	}
	if a, _ := Check(ctx, r3, "zz.example.test"); a != Missing {
		t.Errorf("missing name on NXNAME zone = %v", a)
	}
}

func TestSlowForMissing(t *testing.T) {
	ctx := context.Background()
	zone := dnstest.Zone{A: map[string][]string{"example.test": {"192.0.2.1"}}}
	if SlowForMissing(ctx, resolver(t, dnstest.Start(t, zone).Addr), "example.test") {
		t.Error("server that answers NXDOMAIN reported as slow")
	}
	zone.DropMissing = true
	drop := dnstest.Start(t, zone)
	r, err := resolve.New(resolve.Options{Servers: []string{drop.Addr}, Timeout: 200 * time.Millisecond, Attempts: 1, QPS: 10000})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if !SlowForMissing(ctx, r, "example.test") {
		t.Error("server that never answers for missing names not reported as slow")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("probes should run at once, took %v", d)
	}
}

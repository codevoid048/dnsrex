package engine

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/dnstest"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/source"
	"github.com/codevoid048/dnsrex/internal/target"
)

func words(t *testing.T, w ...string) *active.Wordlist {
	t.Helper()
	p := filepath.Join(t.TempDir(), "words.txt")
	data := ""
	for _, x := range w {
		data += x + "\n"
	}
	os.WriteFile(p, []byte(data), 0o600)
	l, err := active.FromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestActiveDiscovery(t *testing.T) {
	z := dnstest.Zone{
		Apex: "example.test",
		A: map[string][]string{
			"example.test":         {"192.0.2.1"},
			"www.example.test":     {"192.0.2.2"},
			"vpn.example.test":     {"192.0.2.3"}, // brute force
			"api1.example.test":    {"192.0.2.4"}, // passive
			"api2.example.test":    {"192.0.2.5"}, // permutation of api1
			"a.dev.example.test":   {"192.0.2.6"}, // three under dev: recursion
			"b.dev.example.test":   {"192.0.2.6"},
			"c.dev.example.test":   {"192.0.2.6"},
			"vpn.dev.example.test": {"192.0.2.7"}, // recursive brute force
			"*.wild.example.test":  {"192.0.2.9"},
			"x.wild.example.test":  {"192.0.2.9"},
		},
		Denial: "compact",
	}
	main := dnstest.Start(t, z)
	// The candidate resolver also answers for ghost.example.test, which the
	// main resolver does not know: a poisoned or stale answer that must be
	// rejected at confirmation.
	z2 := z
	z2.A = map[string][]string{"ghost.example.test": {"192.0.2.66"}}
	for k, v := range z.A {
		z2.A[k] = v
	}
	cand := dnstest.Start(t, z2)

	res, _ := resolve.New(resolve.Options{Servers: []string{main.Addr}, Timeout: time.Second, QPS: 10000})
	candRes, _ := resolve.New(resolve.Options{Servers: []string{cand.Addr}, Timeout: time.Second, QPS: 10000})
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Sources:  []source.Source{&fakeSource{name: "ct", names: []string{"www.example.test", "api1.example.test", "a.dev.example.test", "b.dev.example.test", "c.dev.example.test", "x.wild.example.test"}}},
		Resolver: res,
		Mine:     true,
		Active: &ActiveConfig{
			Resolver: candRes,
			Words:    words(t, "www", "vpn", "ghost", "nothere"),
			Permute:  true,
			Zone:     active.ZoneOptions{Servers: []string{main.Addr}, Allow: func(ip netip.Addr) bool { return ip.IsLoopback() }, Timeout: time.Second},
		},
	}
	var c collector
	sum := Run(context.Background(), cfg, c.emit)
	hosts := c.finalHosts()

	check := func(name string, src string) {
		t.Helper()
		h, ok := hosts[name]
		if !ok {
			t.Errorf("%s not found", name)
			return
		}
		if !slices.Contains(h.Sources, src) {
			t.Errorf("%s sources %v, want %s", name, h.Sources, src)
		}
	}
	check("vpn.example.test", SourceBrute)
	check("www.example.test", SourceBrute) // also passive: tagged by both
	check("www.example.test", "ct")
	check("api2.example.test", SourcePermute)
	check("vpn.dev.example.test", SourceBrute)

	if _, ok := hosts["ghost.example.test"]; ok {
		t.Error("unconfirmed candidate shown")
	}
	if _, ok := hosts["nothere.example.test"]; ok {
		t.Error("nonexistent candidate shown")
	}
	for n := range hosts {
		if n != "x.wild.example.test" && len(n) > len(".wild.example.test") && n[len(n)-len(".wild.example.test"):] == ".wild.example.test" {
			t.Errorf("candidate under wildcard shown: %s", n)
		}
	}
	for _, ev := range c.events {
		if he, ok := ev.(HostEvent); ok && he.Host.Name == "ghost.example.test" {
			t.Fatal("hidden candidate leaked in an event")
		}
	}
	if sum.ActiveRejected < 1 || sum.ActiveOnly < 3 || sum.ActiveTried < 5 {
		t.Errorf("summary rejected %d only %d tried %d", sum.ActiveRejected, sum.ActiveOnly, sum.ActiveTried)
	}

	var zone *ZoneEvent
	jobs := map[string]SourceEvent{}
	for _, ev := range c.events {
		switch e := ev.(type) {
		case ZoneEvent:
			zone = &e
		case SourceEvent:
			if e.Active && e.State != SourceRunning {
				jobs[e.Name] = e
			}
		}
	}
	if zone == nil || zone.Info.Denial != active.DenialCompact || zone.Info.Nameservers[0].AXFR != active.AXFRRefused {
		t.Errorf("zone event: %+v", zone)
	}
	for _, j := range []string{JobZone, JobBrute, JobRecursive, JobPermute + " 1"} {
		if _, ok := jobs[j]; !ok {
			t.Errorf("job %s never finished: %v", j, jobs)
		}
	}
	if b := jobs[JobBrute]; b.Tried != 4 || b.Count < 2 {
		t.Errorf("brute job: %+v", b)
	}
}

func TestLyingResolverBlocksCandidates(t *testing.T) {
	main := dnstest.Start(t, dnstest.Zone{Apex: "example.test", A: map[string][]string{"example.test": {"192.0.2.1"}}})
	liar := dnstest.Start(t, dnstest.Zone{LieNXDom: "198.51.100.1"})
	res, _ := resolve.New(resolve.Options{Servers: []string{main.Addr}, Timeout: time.Second, QPS: 10000})
	lres, _ := resolve.New(resolve.Options{Servers: []string{liar.Addr}, Timeout: time.Second, QPS: 10000})
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Resolver: res,
		Active: &ActiveConfig{Resolver: lres, Words: words(t, "a", "b"), Permute: true,
			Zone: active.ZoneOptions{Servers: []string{main.Addr}, Allow: func(ip netip.Addr) bool { return ip.IsLoopback() }, Timeout: time.Second}},
	}
	var c collector
	sum := Run(context.Background(), cfg, c.emit)
	if sum.Hosts != 1 || sum.ActiveTried != 0 {
		t.Fatalf("hosts %d tried %d", sum.Hosts, sum.ActiveTried)
	}
	var brute SourceEvent
	for _, ev := range c.events {
		if e, ok := ev.(SourceEvent); ok && e.Name == JobBrute && e.State == SourceFailed {
			brute = e
		}
	}
	if brute.Err == "" {
		t.Error("brute job should fail with the lying resolver explained")
	}
}

func TestSilentResolverBlocksCandidates(t *testing.T) {
	zone := dnstest.Zone{Apex: "example.test", A: map[string][]string{"example.test": {"192.0.2.1"}, "a.example.test": {"192.0.2.2"}}}
	main := dnstest.Start(t, zone)
	zone.DropMissing = true
	silent := dnstest.Start(t, zone)
	res, _ := resolve.New(resolve.Options{Servers: []string{main.Addr}, Timeout: time.Second, QPS: 10000})
	sres, _ := resolve.New(resolve.Options{Servers: []string{silent.Addr}, Timeout: 200 * time.Millisecond, Attempts: 1, QPS: 10000})
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Resolver: res,
		Active: &ActiveConfig{Resolver: sres, Words: words(t, "a", "b", "c"), Permute: true,
			Zone: active.ZoneOptions{Servers: []string{main.Addr}, Allow: func(ip netip.Addr) bool { return ip.IsLoopback() }, Timeout: time.Second}},
	}
	var c collector
	sum := Run(context.Background(), cfg, c.emit)
	if sum.ActiveTried != 0 {
		t.Fatalf("candidate lookups ran through a resolver that drops misses: tried %d", sum.ActiveTried)
	}
	var brute SourceEvent
	warned := false
	for _, ev := range c.events {
		switch e := ev.(type) {
		case SourceEvent:
			if e.Name == JobBrute && e.State == SourceFailed {
				brute = e
			}
			if e.Name == JobRecursive || strings.HasPrefix(e.Name, JobPermute) {
				t.Errorf("%s started after the resolver check failed", e.Name)
			}
		case LogEvent:
			warned = warned || strings.Contains(e.Msg, "--active-resolvers")
		}
	}
	if !strings.Contains(brute.Err, "--active-resolvers") {
		t.Errorf("brute error should point to --active-resolvers, got %q", brute.Err)
	}
	if !warned {
		t.Error("no Log entry explaining the skipped brute force")
	}
}

func TestMining(t *testing.T) {
	srv := dnstest.Start(t, dnstest.Zone{
		A:     map[string][]string{"example.test": {"192.0.2.1"}, "www.example.test": {"192.0.2.2"}, "mail.example.test": {"192.0.2.3"}, "lb.example.test": {"192.0.2.4"}},
		CNAME: map[string]string{"shop.example.test": "lb.example.test"},
		TXT:   map[string][]string{"example.test": {"v=spf1 include:_spf.example.test a:mail.example.test ~all"}, "_dmarc.example.test": {"v=DMARC1; p=none; rua=mailto:d@reports.example.test"}},
	})
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Sources:  []source.Source{&fakeSource{name: "ct", names: []string{"shop.example.test"}}},
		Resolver: res,
		Mine:     true,
	}
	var c collector
	Run(context.Background(), cfg, c.emit)
	hosts := c.finalHosts()
	for _, want := range []string{"lb.example.test", "mail.example.test", "_spf.example.test", "reports.example.test"} {
		if _, ok := hosts[want]; !ok {
			t.Errorf("mining missed %s", want)
		}
	}
	cfg.Mine = false
	var c2 collector
	Run(context.Background(), cfg, c2.emit)
	if _, ok := c2.finalHosts()["lb.example.test"]; ok {
		t.Error("mining ran while disabled")
	}
}

func TestHistorySeeds(t *testing.T) {
	srv := dnstest.Start(t, dnstest.Zone{A: map[string][]string{"example.test": {"192.0.2.1"}, "old.example.test": {"192.0.2.2"}}})
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	var c collector
	Run(context.Background(), Config{Domain: target.Domain{Name: "example.test", Registrable: "example.test"}, Resolver: res,
		Seeds: []string{"old.example.test", "gone.example.test", "evil.org"}}, c.emit)
	hosts := c.finalHosts()
	if h := hosts["old.example.test"]; h.Status != resolve.StatusResolved || !slices.Contains(h.Sources, SourceHistory) {
		t.Errorf("old: %+v", h)
	}
	if h := hosts["gone.example.test"]; h.Status != resolve.StatusNXDomain {
		t.Errorf("gone should be re-checked and found dead: %+v", h)
	}
	if _, ok := hosts["evil.org"]; ok {
		t.Error("out of scope seed accepted")
	}
}

// TestRetryAndEmptyNodes covers two ways candidates used to be lost: a
// lookup that fails once (SERVFAIL or timeout) is retried, and a name that
// exists without addresses (an empty non-terminal) seeds recursive brute
// force under it.
func TestRetryAndEmptyNodes(t *testing.T) {
	z := dnstest.Zone{
		A: map[string][]string{
			"example.test":           {"192.0.2.1"},
			"flaky.example.test":     {"192.0.2.2"},
			"mail.corp.example.test": {"192.0.2.3"}, // corp has no records of its own
		},
		ENT:   true,
		Flaky: map[string]int{"flaky.example.test": 3}, // every attempt of the first lookup fails
	}
	srv := dnstest.Start(t, z)
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Resolver: res,
		Active: &ActiveConfig{
			Resolver: res,
			Words:    words(t, "corp", "flaky", "no1", "no2", "no3", "no4", "no5", "no6"),
			Zone:     active.ZoneOptions{Servers: []string{srv.Addr}, Allow: func(ip netip.Addr) bool { return ip.IsLoopback() }, Timeout: time.Second},
		},
	}
	var c collector
	Run(context.Background(), cfg, c.emit)
	hosts := c.finalHosts()
	if h := hosts["flaky.example.test"]; h.Status != resolve.StatusResolved {
		t.Errorf("flaky name not recovered by retry: %+v", h)
	}
	if h := hosts["mail.corp.example.test"]; h.Status != resolve.StatusResolved {
		t.Errorf("name under empty node not found: %+v", h)
	}
	if _, ok := hosts["corp.example.test"]; ok {
		t.Error("empty node must not be listed as a host")
	}
	var brute, rec SourceEvent
	for _, e := range c.events {
		if s, ok := e.(SourceEvent); ok && s.State == SourceDone {
			switch s.Name {
			case JobBrute:
				brute = s
			case JobRecursive:
				rec = s
			}
		}
	}
	if !strings.Contains(brute.Note, "1 lookups failed, retried: 1 found, 0 still failed") {
		t.Errorf("brute note = %q", brute.Note)
	}
	if rec.Hits != 1 {
		t.Errorf("recursive job = %+v", rec)
	}
}

func TestNoRetryWhenResolverBroken(t *testing.T) {
	flaky := map[string]int{}
	for _, w := range []string{"a", "b", "c", "d"} {
		flaky[w+".example.test"] = 100
	}
	srv := dnstest.Start(t, dnstest.Zone{A: map[string][]string{"example.test": {"192.0.2.1"}}, Flaky: flaky})
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	var c collector
	Run(context.Background(), Config{Domain: target.Domain{Name: "example.test", Registrable: "example.test"}, Resolver: res,
		Active: &ActiveConfig{Resolver: res, Words: words(t, "a", "b", "c", "d", "e"),
			Zone: active.ZoneOptions{Servers: []string{srv.Addr}, Allow: func(ip netip.Addr) bool { return ip.IsLoopback() }, Timeout: time.Second}}}, c.emit)
	for _, e := range c.events {
		if s, ok := e.(SourceEvent); ok && s.Name == JobBrute && s.State == SourceDone && !strings.Contains(s.Note, "too many to retry") {
			t.Errorf("note = %q", s.Note)
		}
	}
}

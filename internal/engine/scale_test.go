package engine

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/dnstest"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/source"
	"github.com/codevoid048/dnsrex/internal/target"
)

// TestScale1000Names checks the step 1 target: 1,000 names resolved in
// under 30s at the default DNS rate cap (300 qps) and concurrency.
func TestScale1000Names(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	zone := dnstest.Zone{A: map[string][]string{"example.test": {"192.0.2.1"}}}
	var names []string
	for i := 0; i < 1000; i++ {
		n := "h" + strconv.Itoa(i) + ".example.test"
		names = append(names, n)
		if i%2 == 0 {
			zone.A[n] = []string{"192.0.2." + strconv.Itoa(i%250+1)}
		}
	}
	srv := dnstest.Start(t, zone)
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second}) // default QPS 300
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Sources:  []source.Source{&fakeSource{name: "bulk", names: names}},
		Resolver: res,
	}
	start := time.Now()
	sum := Run(context.Background(), cfg, func(Event) {})
	took := time.Since(start)
	t.Logf("1001 hosts resolved in %s (%d DNS queries)", took.Round(time.Millisecond), srv.Queries())
	if sum.Hosts != 1001 || sum.ByStatus[resolve.StatusResolved] != 501 {
		t.Fatalf("summary %+v", sum)
	}
	if took > 30*time.Second {
		t.Fatalf("took %s, target 30s", took)
	}
}

// TestScale200Probes checks 200 hosts probed in under 60s against a local
// server with 50ms latency, at default probe concurrency and per-IP cap.
func TestScale200Probes(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.Write([]byte("<title>ok</title>"))
	}))
	defer web.Close()
	_, ps, _ := net.SplitHostPort(web.Listener.Addr().String())
	port, _ := strconv.Atoi(ps)

	zone := dnstest.Zone{A: map[string][]string{"example.test": {"127.0.0.1"}}}
	var names []string
	for i := 0; i < 200; i++ {
		n := "w" + strconv.Itoa(i) + ".example.test"
		names = append(names, n)
		zone.A[n] = []string{"127.0.0.1"}
	}
	srv := dnstest.Start(t, zone)
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Sources:  []source.Source{&fakeSource{name: "bulk", names: names}},
		Resolver: res,
		Prober:   loopbackProber(t, port),
	}
	start := time.Now()
	sum := Run(context.Background(), cfg, func(Event) {})
	took := time.Since(start)
	t.Logf("%d hosts probed in %s", sum.Probed, took.Round(time.Millisecond))
	if sum.Probed != 201 || sum.Web != 201 {
		t.Fatalf("probed %d web %d", sum.Probed, sum.Web)
	}
	if took > 60*time.Second {
		t.Fatalf("took %s, target 60s", took)
	}
}

// TestScaleActive checks engine overhead for active discovery: 20k
// built-in words plus permutations against a local server with the rate
// cap lifted. Real scans are bound by --qps, not by this pipeline.
func TestScaleActive(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	zone := dnstest.Zone{Apex: "example.test", A: map[string][]string{"example.test": {"192.0.2.1"}}}
	var passive []string
	for i := 0; i < 300; i++ {
		n := "app" + strconv.Itoa(i) + ".example.test"
		zone.A[n] = []string{"192.0.2.2"}
		passive = append(passive, n)
	}
	for _, w := range []string{"www", "mail", "vpn", "dev", "api", "portal"} {
		zone.A[w+".example.test"] = []string{"192.0.2.3"}
	}
	srv := dnstest.Start(t, zone)
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 50000})
	cfg := Config{
		Domain:      target.Domain{Name: "example.test", Registrable: "example.test"},
		Sources:     []source.Source{&fakeSource{name: "ct", names: passive}},
		Resolver:    res,
		Concurrency: 100,
		Active: &ActiveConfig{Permute: true, PermuteRounds: 1,
			Zone: active.ZoneOptions{Servers: []string{srv.Addr}, Allow: func(netip.Addr) bool { return true }, Timeout: time.Second}},
	}
	start := time.Now()
	sum := Run(context.Background(), cfg, func(Event) {})
	took := time.Since(start)
	t.Logf("%d candidates checked in %s, %d hosts (%d only by active), %d DNS queries", sum.ActiveTried, took.Round(time.Millisecond), sum.Hosts, sum.ActiveOnly, srv.Queries())
	if sum.ActiveTried < 40_000 || sum.ActiveOnly < 6 {
		t.Fatalf("tried %d active-only %d", sum.ActiveTried, sum.ActiveOnly)
	}
	if took > 60*time.Second {
		t.Fatalf("took %s", took)
	}
}

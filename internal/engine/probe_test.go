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

	"github.com/codevoid048/dnsrex/internal/dnstest"
	"github.com/codevoid048/dnsrex/internal/probe"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/source"
	"github.com/codevoid048/dnsrex/internal/target"
)

// loopbackProber probes everything on 127.0.0.1 at the given HTTP port.
func loopbackProber(t *testing.T, httpPort int) *probe.Prober {
	t.Helper()
	p := probe.New(probe.Options{
		Root:    "example.test",
		Allow:   func(ip netip.Addr) bool { return ip == netip.MustParseAddr("127.0.0.1") },
		Timeout: 3 * time.Second,
	})
	probe.SetPortsForTest(p, 1, httpPort) // nothing listens on 1: HTTPS fails fast
	return p
}

func TestProbeStage(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<title>Hello</title>"))
	}))
	defer web.Close()
	_, portStr, _ := net.SplitHostPort(web.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	srv := dnstest.Start(t, dnstest.Zone{A: map[string][]string{
		"example.test":       {"127.0.0.1"},
		"www.example.test":   {"127.0.0.1"},
		"intra.example.test": {"10.1.2.3"},
		"*.dev.example.test": {"127.0.0.1"},
		"dev.example.test":   {"127.0.0.9"},
	}})
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Sources:  []source.Source{&fakeSource{name: "a", names: []string{"www.example.test", "intra.example.test", "x.dev.example.test", "gone.example.test"}}},
		Resolver: res,
		Prober:   loopbackProber(t, port),
	}
	var c collector
	sum := Run(context.Background(), cfg, c.emit)
	hosts := c.finalHosts()

	www := hosts["www.example.test"]
	if www.Probe != ProbeDone || www.Web == nil || www.Web.HTTP == nil || www.Web.HTTP.Title != "Hello" {
		t.Fatalf("www: probe %s web %+v", www.Probe, www.Web)
	}
	if intra := hosts["intra.example.test"]; intra.Probe != ProbeSkipped || intra.Web.Skipped != "no public address" || len(intra.Internal) != 1 {
		t.Errorf("intra: %+v %+v", intra.Probe, intra.Web)
	}
	if wild := hosts["x.dev.example.test"]; wild.Probe != ProbeSkipped || wild.Web.Skipped != "wildcard match" {
		t.Errorf("wildcard: %+v", wild.Web)
	}
	if gone := hosts["gone.example.test"]; gone.Probe != "" || gone.Web != nil {
		t.Errorf("unresolved host should not be probed: %+v", gone)
	}
	if sum.Probed < 2 || sum.Web < 2 { // root and www
		t.Errorf("summary probed %d web %d", sum.Probed, sum.Web)
	}
}

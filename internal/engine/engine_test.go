package engine

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/dnstest"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/source"
	"github.com/codevoid048/dnsrex/internal/target"
)

type fakeSource struct {
	name  string
	names []string
	err   error
	block bool
}

func (f *fakeSource) Name() string { return f.name }
func (f *fakeSource) Run(ctx context.Context, _ string, emit func(source.Finding)) error {
	for _, n := range f.names {
		emit(source.Finding{Name: n, Source: f.name})
	}
	if f.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.err
}

type collector struct {
	mu     sync.Mutex
	events []Event
}

func (c *collector) emit(e Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, e)
}

func (c *collector) finalHosts() map[string]Host {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]Host{}
	for _, e := range c.events {
		if he, ok := e.(HostEvent); ok && he.Final {
			out[he.Host.Name] = he.Host
		}
	}
	return out
}

func TestRunEndToEnd(t *testing.T) {
	srv := dnstest.Start(t, dnstest.Zone{
		A: map[string][]string{
			"example.test":       {"192.0.2.1"},
			"www.example.test":   {"192.0.2.2"},
			"api.example.test":   {"192.0.2.3"},
			"*.dev.example.test": {"192.0.2.9"},
			"dev.example.test":   {"192.0.2.8"},
			"ns1.example.test":   {"192.0.2.53"},
		},
		NS: map[string][]string{"example.test": {"ns1.example.test"}},
	})
	res, err := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	if err != nil {
		t.Fatal(err)
	}
	d := target.Domain{Name: "example.test", Registrable: "example.test"}
	cfg := Config{
		Domain: d,
		Sources: []source.Source{
			&fakeSource{name: "a", names: []string{"WWW.example.test", "api.example.test", "evil.org", "junk.dev.example.test", "gone.example.test"}},
			&fakeSource{name: "b", names: []string{"www.example.test", "*.api.example.test"}},
			&fakeSource{name: "broken", err: errors.New("http 502")},
		},
		Resolver:    res,
		Concurrency: 4,
	}
	var c collector
	sum := Run(context.Background(), cfg, c.emit)

	hosts := c.finalHosts()
	for _, n := range []string{"example.test", "www.example.test", "api.example.test", "junk.dev.example.test", "gone.example.test", "ns1.example.test"} {
		if _, ok := hosts[n]; !ok {
			t.Errorf("missing host %s (have %v)", n, keys(hosts))
		}
	}
	if _, ok := hosts["evil.org"]; ok {
		t.Error("out of scope name leaked into results")
	}
	if www := hosts["www.example.test"]; !slices.Equal(www.Sources, []string{"a", "b"}) {
		t.Errorf("www sources = %v, want merged [a b]", www.Sources)
	}
	if api := hosts["api.example.test"]; !api.FromWildcardCert {
		t.Error("api should be flagged from wildcard cert")
	}
	if j := hosts["junk.dev.example.test"]; j.Wildcard != "*.dev.example.test" {
		t.Errorf("junk wildcard = %q", j.Wildcard)
	}
	if g := hosts["gone.example.test"]; g.Status != resolve.StatusNXDomain {
		t.Errorf("gone status = %s", g.Status)
	}
	if ns := hosts["ns1.example.test"]; !slices.Contains(ns.Sources, SourceDNS) {
		t.Errorf("ns1 sources = %v, want dns-records", ns.Sources)
	}
	if !slices.Contains(sum.SourcesFailed, "broken") {
		t.Errorf("failed sources = %v", sum.SourcesFailed)
	}
	if !slices.Contains(sum.SourcesOK, "a") || len(sum.SourcesOK) != 2 {
		t.Errorf("ok sources = %v", sum.SourcesOK)
	}
	if sum.Dropped == 0 || sum.WildcardHosts != 1 || sum.Hosts != len(hosts) {
		t.Errorf("summary = %+v", sum)
	}
	if _, ok := c.events[len(c.events)-1].(DoneEvent); !ok {
		t.Error("last event must be DoneEvent")
	}
}

func TestRunCancel(t *testing.T) {
	srv := dnstest.Start(t, dnstest.Zone{A: map[string][]string{"example.test": {"192.0.2.1"}}})
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	ctx, cancel := context.WithCancel(context.Background())
	cfg := Config{
		Domain:   target.Domain{Name: "example.test", Registrable: "example.test"},
		Sources:  []source.Source{&fakeSource{name: "slow", block: true}},
		Resolver: res,
	}
	done := make(chan Summary)
	go func() { done <- Run(ctx, cfg, func(Event) {}) }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case s := <-done:
		if !s.Cancelled {
			t.Error("summary not marked cancelled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func keys(m map[string]Host) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// TestStopMarksRunningSourcesStopped: there is no scan time limit, so a
// source may run until the user stops the scan. It must then show as
// stopped, not stay "running" forever.
func TestStopMarksRunningSourcesStopped(t *testing.T) {
	srv := dnstest.Start(t, dnstest.Zone{A: map[string][]string{"example.test": {"192.0.2.1"}}})
	res, _ := resolve.New(resolve.Options{Servers: []string{srv.Addr}, Timeout: time.Second, QPS: 10000})
	ctx, cancel := context.WithCancel(context.Background())
	var c collector
	done := make(chan Summary)
	go func() {
		done <- Run(ctx, Config{Domain: target.Domain{Name: "example.test", Registrable: "example.test"}, Resolver: res,
			Sources: []source.Source{&fakeSource{name: "slow", block: true}, &fakeSource{name: "quick", names: []string{"www.example.test"}}}}, c.emit)
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	sum := <-done
	if !sum.Cancelled {
		t.Error("summary should say cancelled")
	}
	last := map[string]SourceState{}
	for _, e := range c.events {
		if s, ok := e.(SourceEvent); ok {
			last[s.Name] = s.State
		}
	}
	if last["slow"] != SourceStopped || last["quick"] != SourceDone {
		t.Errorf("final states = %v", last)
	}
}

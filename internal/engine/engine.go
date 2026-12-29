// Package engine runs a scan: discovery sources, RDAP and apex DNS in
// parallel, then normalise, scope check, dedupe, resolve, wildcard filter,
// network attribution and HTTP/TLS probing for every name. Progress streams
// out as events so a TUI or JSON writer can render results as they arrive.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/asn"
	"github.com/codevoid048/dnsrex/internal/hosting"
	"github.com/codevoid048/dnsrex/internal/netsafe"
	"github.com/codevoid048/dnsrex/internal/probe"
	"github.com/codevoid048/dnsrex/internal/rdap"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/source"
	"github.com/codevoid048/dnsrex/internal/target"
	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// SourceDNS is the pseudo-source for names mined from the apex records.
const SourceDNS = "dns-records"

// SourceInput marks the scan root itself.
const SourceInput = "input"

// SourceHistory marks names re-checked because an earlier scan saw them.
const SourceHistory = "history"

// Config wires a scan together.
type Config struct {
	Domain           target.Domain
	Sources          []source.Source
	RDAP             *rdap.Client // nil skips RDAP
	Resolver         *resolve.Resolver
	ASN              asn.Lookup    // nil skips network attribution
	Prober           *probe.Prober // nil skips HTTP/TLS probing
	Concurrency      int           // resolver workers, default 50
	ProbeConcurrency int           // hosts probed at once, default 25
	Mine             bool          // follow names referenced by records, certificates and responses
	Seeds            []string      // names from earlier scans, re-checked every scan
	Active           *ActiveConfig // nil: no active discovery
}

// ProbeState tracks a host through the probe stage.
type ProbeState string

const (
	ProbeQueued  ProbeState = "queued"
	ProbeDone    ProbeState = "done"
	ProbeSkipped ProbeState = "skipped"
)

// Host is everything known about one name. Events carry copies.
type Host struct {
	Name             string    `json:"name"`
	Sources          []string  `json:"sources"`
	FromWildcardCert bool      `json:"from_wildcard_cert,omitempty"`
	CertSightings    int       `json:"cert_sightings,omitempty"`
	CertIssuer       string    `json:"cert_issuer,omitempty"`
	CertNotAfter     time.Time `json:"cert_not_after,omitzero"`
	CertFirstSeen    time.Time `json:"cert_first_seen,omitzero"`
	resolve.Host
	Wildcard   string        `json:"wildcard,omitempty"` // matching wildcard owner
	Provider   string        `json:"provider,omitempty"` // from CNAME
	Internal   []string      `json:"internal_ips,omitempty"`
	Net        []asn.Info    `json:"net,omitempty"`
	ResolvedAt time.Time     `json:"resolved_at,omitzero"`
	Probe      ProbeState    `json:"probe_state,omitempty"`
	Web        *probe.Result `json:"web,omitempty"`

	// hidden marks an active discovery candidate that has not been
	// confirmed by the resolve stage yet; it is never emitted.
	hidden bool
	job    string
}

// Hosting is the best hosting label: CNAME hint first, then ASN name.
func (h *Host) Hosting() string {
	if h.Provider != "" {
		return h.Provider
	}
	for i := range h.Net {
		if l := h.Net[i].Label(); l != "" {
			return l
		}
	}
	return ""
}

func (h *Host) clone() Host {
	c := *h
	c.Sources = slices.Clone(h.Sources)
	c.CNAMEs = slices.Clone(h.CNAMEs)
	c.IPv4 = slices.Clone(h.IPv4)
	c.IPv6 = slices.Clone(h.IPv6)
	c.Internal = slices.Clone(h.Internal)
	c.Net = slices.Clone(h.Net)
	return c // Web is replaced, never mutated, so sharing the pointer is safe
}

type probeJob struct {
	name string
	ips  []netip.Addr
}

type probeDone struct {
	name string
	res  *probe.Result
}

// trackSources wraps emit to remember the last state of every source and
// active job. When a scan is stopped, jobs still running never send their
// final event, so markStopped reports them as stopped instead of leaving
// them shown as running.
func trackSources(emit func(Event)) (func(Event), func()) {
	var mu sync.Mutex
	last := map[string]SourceEvent{}
	var order []string
	wrapped := func(e Event) {
		if s, ok := e.(SourceEvent); ok {
			mu.Lock()
			if _, seen := last[s.Name]; !seen {
				order = append(order, s.Name)
			}
			last[s.Name] = s
			mu.Unlock()
		}
		emit(e)
	}
	markStopped := func() {
		mu.Lock()
		var stopped []SourceEvent
		for _, n := range order {
			if s := last[n]; s.State == SourceRunning {
				s.State = SourceStopped
				last[n] = s
				stopped = append(stopped, s)
			}
		}
		mu.Unlock()
		for _, s := range stopped {
			emit(s)
		}
	}
	return wrapped, markStopped
}

// Run executes the scan, calling emit (which must be safe for concurrent
// use) for every event. It returns when all work is done or ctx ends.
func Run(ctx context.Context, cfg Config, emit func(Event)) Summary {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 50
	}
	if cfg.ProbeConcurrency <= 0 {
		cfg.ProbeConcurrency = 25
	}
	emit, markStopped := trackSources(emit)
	start := time.Now()
	root := cfg.Domain.Name
	emit(LogEvent{Time: start, Level: LevelInfo, Msg: fmt.Sprintf("scan started for %s using resolvers %s", root, strings.Join(cfg.Resolver.Servers(), ", "))})
	if cfg.Prober == nil {
		emit(LogEvent{Time: start, Level: LevelInfo, Msg: "HTTP/TLS probing disabled"})
	}
	if cfg.Active != nil {
		cfg.Active.defaults(cfg.Resolver)
		emit(LogEvent{Time: start, Level: LevelWarn, Msg: "active discovery enabled: brute force, permutations, zone transfer and NSEC walking against " + root})
	}

	msgs := make(chan msg, 1024)
	producers := 0

	if cfg.RDAP != nil {
		go func() {
			t := time.Now()
			info, err := cfg.RDAP.Lookup(ctx, cfg.Domain.Registrable)
			ev := RDAPEvent{Info: info, Duration: time.Since(t)}
			if err != nil {
				ev.Err = errString(err)
			}
			emit(ev)
		}()
	}

	producers++
	emit(SourceEvent{Name: SourceDNS, State: SourceRunning})
	go func() {
		t := time.Now()
		recs := cfg.Resolver.LookupDomain(ctx, root)
		emit(RecordsEvent{Records: recs, Duration: time.Since(t)})
		var names []string
		names = append(names, recs.NS...)
		for _, mx := range recs.MX {
			names = append(names, mx.Host)
		}
		if recs.SOA != nil {
			names = append(names, recs.SOA.NS)
		}
		if cfg.Mine {
			names = append(names, mailHosts(recs)...)
		}
		for _, n := range names {
			send(ctx, msgs, msg{finding: &source.Finding{Name: n, Source: SourceDNS}})
		}
		send(ctx, msgs, msg{done: &sourceDone{name: SourceDNS, dur: time.Since(t)}})
	}()

	for _, s := range cfg.Sources {
		producers++
		emit(SourceEvent{Name: s.Name(), State: SourceRunning})
		go func() {
			t := time.Now()
			err := s.Run(ctx, root, func(f source.Finding) {
				select {
				case msgs <- msg{finding: &f}:
				case <-ctx.Done():
				}
			})
			if err == nil && ctx.Err() != nil {
				err = ctx.Err()
			}
			send(ctx, msgs, msg{done: &sourceDone{name: s.Name(), err: err, dur: time.Since(t)}})
		}()
	}

	// Resolve stage.
	wild := resolve.NewWildcard(cfg.Resolver, root)
	queue := make(chan string)
	results := make(chan Host, cfg.Concurrency)
	for i := 0; i < cfg.Concurrency; i++ {
		go func() {
			for name := range queue {
				results <- resolveHost(ctx, cfg, wild, name)
			}
		}()
	}

	// Probe stage.
	probeQ := make(chan probeJob)
	probeResults := make(chan probeDone, cfg.ProbeConcurrency)
	if cfg.Prober != nil {
		for i := 0; i < cfg.ProbeConcurrency; i++ {
			go func() {
				for j := range probeQ {
					probeResults <- probeDone{name: j.name, res: cfg.Prober.Probe(ctx, j.name, j.ips)}
				}
			}()
		}
	}

	a := &aggregator{root: root, hosts: map[string]*Host{}, perSource: map[string]int{}, jobCount: map[string]int{},
		tried: map[string]bool{}, jobFinal: map[string]SourceEvent{}, emit: emit, prober: cfg.Prober, mine: cfg.Mine}
	a.add(source.Finding{Name: root, Source: SourceInput}, "", false)
	for _, n := range cfg.Seeds {
		a.add(source.Finding{Name: n, Source: SourceHistory}, "", false)
	}
	if len(cfg.Seeds) > 0 {
		emit(LogEvent{Time: start, Level: LevelInfo, Msg: fmt.Sprintf("re-checking %d names from earlier scans", len(cfg.Seeds))})
	}
	if cfg.Active != nil {
		a.candWild = active.NewWildcardCache(cfg.Active.Resolver)
		producers += startActive(ctx, cfg, a.candWild, emit, msgs)
	}

	var sum Summary
	inflight, probing := 0, 0
	stop := func() Summary {
		close(queue)
		close(probeQ)
		return a.finish(sum, start, wild, emit)
	}
	for {
		if producers == 0 && len(a.pending) == 0 && inflight == 0 && len(a.probePending) == 0 && probing == 0 {
			// Idle: start the next active round, or finish.
			n, more := a.nextStage(ctx, cfg, wild, msgs)
			producers += n
			if !more && n == 0 {
				break
			}
			continue
		}
		var send chan string
		var next string
		if len(a.pending) > 0 {
			send, next = queue, a.pending[0]
		}
		var psend chan probeJob
		var pnext probeJob
		if len(a.probePending) > 0 {
			psend, pnext = probeQ, a.probePending[0]
		}
		select {
		case send <- next:
			a.pending = a.pending[1:]
			inflight++
		case psend <- pnext:
			a.probePending = a.probePending[1:]
			probing++
		case m := <-msgs:
			if m.blockActive {
				a.activeBlocked = true
			}
			switch {
			case m.finding != nil:
				a.add(*m.finding, m.job, m.confirm)
			case m.progress != nil:
				p := m.progress
				emit(SourceEvent{Name: p.name, Active: true, State: SourceRunning, Count: a.jobCount[p.name], Tried: p.tried, Total: p.total, Hits: p.hits, Note: p.note})
			case m.node != "":
				if !slices.Contains(a.nodes, m.node) && len(a.nodes) < 50 {
					a.nodes = append(a.nodes, m.node)
				}
			case m.done != nil:
				producers--
				d := m.done
				ev := SourceEvent{Name: d.name, State: SourceDone, Count: a.perSource[d.name], Duration: d.dur}
				if d.active {
					ev.Active, ev.Count, ev.Tried, ev.Total, ev.Hits, ev.Note = true, a.jobCount[d.name], d.tried, d.total, d.hits, d.note
					sum.ActiveTried += d.tried
				}
				switch {
				case d.err != nil:
					ev.State, ev.Err = SourceFailed, errString(d.err)
					if !d.active {
						sum.SourcesFailed = append(sum.SourcesFailed, d.name)
					}
					emit(LogEvent{Time: time.Now(), Level: LevelWarn, Msg: fmt.Sprintf("%s failed: %s", d.name, ev.Err)})
				case !d.active && d.name != SourceDNS:
					sum.SourcesOK = append(sum.SourcesOK, d.name)
				}
				if d.active {
					a.jobFinal[d.name] = ev
				}
				if d.active && d.err == nil {
					emit(LogEvent{Time: time.Now(), Level: LevelInfo, Msg: fmt.Sprintf("%s finished: %d checked, %d confirmed %s", d.name, d.tried, ev.Count, d.note)})
				}
				emit(ev)
			}
		case h := <-results:
			inflight--
			a.resolved(h)
		case p := <-probeResults:
			probing--
			a.probed(p)
		case <-ctx.Done():
			sum.Cancelled = true
			markStopped()
			return stop()
		}
	}
	return stop()
}

func resolveHost(ctx context.Context, cfg Config, wild *resolve.Wildcard, name string) Host {
	h := Host{Name: name, Host: cfg.Resolver.LookupHost(ctx, name)}
	h.Wildcard, _ = wild.Match(ctx, name, h.Host)
	h.Provider = hosting.FromCNAMEs(h.CNAMEs)
	for _, ip := range append(slices.Clone(h.IPv4), h.IPv6...) {
		if netsafe.IsBlocked(ip) {
			h.Internal = append(h.Internal, ip.String())
		}
	}
	if cfg.ASN != nil && h.Status == resolve.StatusResolved && h.Wildcard == "" {
		for i, ip := range append(slices.Clone(h.IPv4), h.IPv6...) {
			if i >= 8 || netsafe.IsBlocked(ip) {
				continue
			}
			if in, err := cfg.ASN.Lookup(ctx, ip); err == nil && in != nil {
				c := *in
				c.IP = ip.String()
				h.Net = append(h.Net, c)
			}
		}
	}
	h.ResolvedAt = time.Now()
	return h
}

// send delivers m unless ctx ends first, so producers never leak after a
// cancelled scan stops reading.
func send(ctx context.Context, ch chan<- msg, m msg) {
	select {
	case ch <- m:
	case <-ctx.Done():
	}
}

type msg struct {
	finding     *source.Finding
	job         string // active job that produced the finding
	confirm     bool   // unconfirmed candidate: hide until resolved
	progress    *jobProgress
	done        *sourceDone
	blockActive bool   // the active resolver is unusable for candidates
	node        string // a name that exists without addresses: seeds recursion
}

type sourceDone struct {
	name   string
	err    error
	dur    time.Duration
	active bool
	tried  int
	total  int
	hits   int
	note   string
}

type jobProgress struct {
	name               string
	tried, total, hits int
	note               string
}

type aggregator struct {
	root         string
	hosts        map[string]*Host
	order        []string
	pending      []string
	probePending []probeJob
	prober       *probe.Prober
	perSource    map[string]int
	emit         func(Event)
	dropped      int
	mine         bool

	// Active discovery state.
	jobCount      map[string]int  // confirmed names per active job
	tried         map[string]bool // permutation candidates already checked
	stage         int             // active rounds started
	stageHits     int             // confirmed active finds since the last round
	activeBlocked bool
	nodes         []string // names that exist without addresses (from root brute force)
	rejected      int
	jobFinal      map[string]SourceEvent // finished jobs, re-sent as late confirmations arrive
	candWild      *active.WildcardCache  // wildcard pre-filter for candidates
}

// add records a finding. confirm marks an active discovery candidate:
// it is resolved like any name but stays hidden until the resolve stage
// confirms it, so unverified guesses never appear as hosts.
func (a *aggregator) add(f source.Finding, job string, confirm bool) {
	nf, ok := target.NormaliseFound(f.Name)
	if !ok || !target.InScope(nf.Name, a.root) {
		if !confirm {
			a.dropped++
		}
		return
	}
	h, exists := a.hosts[nf.Name]
	switch {
	case !exists:
		h = &Host{Name: nf.Name, Host: resolve.Host{Status: resolve.StatusPending}, hidden: confirm, job: job}
		a.hosts[nf.Name] = h
		a.pending = append(a.pending, nf.Name)
		if !confirm {
			a.order = append(a.order, nf.Name)
		}
	case h.hidden && !confirm:
		// A non-candidate source vouches for the name: show it now.
		h.hidden, h.Sources = false, nil
		a.order = append(a.order, nf.Name)
		exists = false
	case h.hidden:
		return
	}
	changed := !exists
	if !slices.Contains(h.Sources, f.Source) {
		h.Sources = append(h.Sources, f.Source)
		sort.Strings(h.Sources)
		if !h.hidden {
			a.perSource[f.Source]++
			if job != "" {
				a.jobCount[job]++
			}
		}
		changed = true
	}
	if h.hidden {
		return
	}
	if nf.Wildcard && !h.FromWildcardCert {
		h.FromWildcardCert, changed = true, true
	}
	if c := f.Cert; c != nil {
		h.CertSightings++
		if c.NotAfter.After(h.CertNotAfter) {
			h.CertNotAfter = c.NotAfter
			h.CertIssuer = textsafe.Clean(c.Issuer, 200)
		}
		if !c.NotBefore.IsZero() && (h.CertFirstSeen.IsZero() || c.NotBefore.Before(h.CertFirstSeen)) {
			h.CertFirstSeen = c.NotBefore
		}
		changed = true
	}
	if changed {
		a.emit(HostEvent{Host: h.clone(), Final: h.Status != resolve.StatusPending && h.Probe != ProbeQueued})
	}
}

func (a *aggregator) probeable(h *Host) bool {
	for _, ip := range append(slices.Clone(h.IPv4), h.IPv6...) {
		if a.prober.Allowed(ip) {
			return true
		}
	}
	return false
}

func (a *aggregator) resolved(r Host) {
	h := a.hosts[r.Name]
	if h == nil {
		return
	}
	h.Host, h.Wildcard, h.Provider, h.Internal, h.Net, h.ResolvedAt = r.Host, r.Wildcard, r.Provider, r.Internal, r.Net, r.ResolvedAt
	if h.hidden {
		// Confirmation: the candidate must resolve (or be a dangling
		// CNAME) through the main resolver and must not be explained by a
		// wildcard.
		if (h.Status != resolve.StatusResolved && !h.Dangling) || h.Wildcard != "" {
			a.rejected++
			return
		}
		h.hidden = false
		a.order = append(a.order, h.Name)
		for _, s := range h.Sources {
			a.perSource[s]++
		}
		a.jobCount[h.job]++
		a.stageHits++
		if ev, ok := a.jobFinal[h.job]; ok {
			ev.Count = a.jobCount[h.job]
			a.jobFinal[h.job] = ev
			a.emit(ev)
		}
	}
	if a.mine {
		for _, c := range h.CNAMEs {
			a.add(source.Finding{Name: c, Source: SourceMined}, "", false)
		}
	}
	if a.prober != nil && h.Status == resolve.StatusResolved {
		switch {
		case h.Wildcard != "":
			h.Probe, h.Web = ProbeSkipped, &probe.Result{Skipped: "wildcard match"}
		case !a.probeable(h):
			h.Probe, h.Web = ProbeSkipped, &probe.Result{Skipped: "no public address"}
		default:
			h.Probe = ProbeQueued
			a.probePending = append(a.probePending, probeJob{name: h.Name, ips: append(slices.Clone(h.IPv4), h.IPv6...)})
		}
	}
	a.emit(HostEvent{Host: h.clone(), Final: h.Probe != ProbeQueued})
}

func (a *aggregator) probed(p probeDone) {
	h := a.hosts[p.name]
	if h == nil {
		return
	}
	h.Web = p.res
	h.Probe = ProbeDone
	if p.res.Skipped != "" {
		h.Probe = ProbeSkipped
	}
	a.emit(HostEvent{Host: h.clone(), Final: true})
	if a.mine {
		a.mineResponse(h)
	}
}

func (a *aggregator) finish(sum Summary, start time.Time, wild *resolve.Wildcard, emit func(Event)) Summary {
	sum.Duration = time.Since(start)
	sum.Dropped = a.dropped
	sum.ActiveRejected = a.rejected
	sum.Wildcards = wild.Active()
	sort.Strings(sum.Wildcards)
	sum.ByStatus = map[resolve.Status]int{}
	for _, n := range a.order {
		h := a.hosts[n]
		sum.Hosts++
		sum.ByStatus[h.Status]++
		if h.Wildcard != "" {
			sum.WildcardHosts++
		}
		if h.Probe == ProbeDone {
			sum.Probed++
		}
		if h.Web.Reachable() {
			sum.Web++
		}
		if h.Web != nil && h.Web.TLS != nil && !h.Web.TLS.Valid {
			sum.TLSIssues++
		}
		if !slices.ContainsFunc(h.Sources, func(s string) bool { return !IsActiveSource(s) }) && len(h.Sources) > 0 {
			sum.ActiveOnly++
		}
	}
	emit(DoneEvent{Summary: sum})
	return sum
}

func errString(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	return textsafe.Clean(err.Error(), 300)
}

// mailHosts mines host names from SPF (include, a, mx, redirect, exists)
// and DMARC report addresses. Only in-scope names survive the aggregator.
func mailHosts(r resolve.DomainRecords) []string {
	var out []string
	for _, t := range r.TXT {
		if !strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			continue
		}
		for _, term := range strings.Fields(t) {
			term = strings.TrimLeft(strings.ToLower(term), "+-~?")
			for _, p := range []string{"include:", "a:", "mx:", "redirect=", "exists:"} {
				if v, ok := strings.CutPrefix(term, p); ok {
					v, _, _ = strings.Cut(v, "/")
					out = append(out, v)
				}
			}
		}
	}
	for _, d := range r.DMARC {
		for _, kv := range strings.Split(d, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(kv), "=")
			if k != "rua" && k != "ruf" {
				continue
			}
			for _, addr := range strings.Split(v, ",") {
				if _, host, ok := strings.Cut(addr, "@"); ok {
					host, _, _ = strings.Cut(host, "!")
					out = append(out, host)
				}
			}
		}
	}
	return out
}

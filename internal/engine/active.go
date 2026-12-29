package engine

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/source"
)

// Finding sources added by active discovery and mining.
const (
	SourceBrute   = "brute"
	SourcePermute = "permute"
	SourceAXFR    = "axfr"
	SourceNSEC    = "nsec"
	SourceMined   = "mined" // names referenced by records, certificates and responses
)

// Active job names, shown as rows in the Sources view.
const (
	JobZone      = "zone"
	JobBrute     = "brute"
	JobRecursive = "recursive"
	JobPermute   = "permute"
)

// IsActiveSource reports whether a finding source sends traffic beyond
// passive lookups. Hosts whose sources are all active were found only
// because the user allowed active discovery.
func IsActiveSource(s string) bool {
	switch s {
	case SourceBrute, SourcePermute, SourceAXFR, SourceNSEC:
		return true
	}
	return false
}

// ActiveConfig turns on active discovery. Callers must only set it after
// the user has confirmed they own the domain or have permission to test
// it.
type ActiveConfig struct {
	Resolver         *resolve.Resolver  // candidate checks; nil uses Config.Resolver
	Concurrency      int                // candidate lookups in flight, default 200 (the resolver's QPS cap still applies)
	Words            *active.Wordlist   // brute force list; nil uses the built-in list
	Permute          bool               // permutations of found names
	PermuteRounds    int                // default 2
	MaxPermutations  int                // per round, default 100k
	RecursiveParents int                // sub-levels brute forced, default 5
	RecursiveMin     int                // hosts directly under a level before it qualifies, default 3
	RecursiveWords   int                // words per sub-level, default 1000
	Zone             active.ZoneOptions // zone transfer and NSEC walking
}

func (c *ActiveConfig) defaults(r *resolve.Resolver) {
	if c.Resolver == nil {
		c.Resolver = r
	}
	if c.Words == nil {
		c.Words = active.Builtin()
	}
	if c.Concurrency <= 0 {
		c.Concurrency = 200
	}
	if c.PermuteRounds <= 0 {
		c.PermuteRounds = 2
	}
	if c.MaxPermutations <= 0 {
		c.MaxPermutations = 100_000
	}
	if c.RecursiveParents <= 0 {
		c.RecursiveParents = 8
	}
	if c.RecursiveMin <= 0 {
		c.RecursiveMin = 3
	}
	if c.RecursiveWords <= 0 {
		c.RecursiveWords = 1000
	}
	if c.Zone.Resolver == nil {
		c.Zone.Resolver = r
	}
}

// candidateJob streams names to check. Hits are sent to the aggregator as
// unconfirmed findings: they only become hosts after the normal resolve
// stage confirms them through Config.Resolver and the wildcard filter.
type candidateJob struct {
	name   string
	source string
	total  int
	each   func(yield func(string) bool) error
	skip   func(ctx context.Context, name string) bool // e.g. under a wildcard
	nodes  bool                                        // report names that exist without addresses
}

// Failed lookups are retried once, more slowly, unless so many failed that
// the resolver itself is the problem.
const (
	maxRetry      = 20_000
	retryMaxShare = 4 // retry only if at most 1 in 4 lookups failed
)

func runCandidates(ctx context.Context, r *resolve.Resolver, conc int, j candidateJob, msgs chan<- msg) {
	start := time.Now()
	names := make(chan string)
	var tried, hits, failed, skipped atomic.Int64
	var mu sync.Mutex
	var failedNames []string
	var note atomic.Value
	note.Store("")
	check := func(n string) error {
		ans, err := active.Check(ctx, r, n)
		switch {
		case ans == active.Found:
			hits.Add(1)
			send(ctx, msgs, msg{finding: &source.Finding{Name: n, Source: j.source}, job: j.name, confirm: true})
		case ans == active.NodeOnly && j.nodes:
			send(ctx, msgs, msg{node: n})
		}
		return err
	}
	var wg sync.WaitGroup
	for range conc {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range names {
				switch {
				case j.skip != nil && j.skip(ctx, n):
					skipped.Add(1)
				default:
					if err := check(n); err != nil && ctx.Err() == nil {
						failed.Add(1)
						mu.Lock()
						if len(failedNames) < maxRetry {
							failedNames = append(failedNames, n)
						}
						mu.Unlock()
					}
				}
				tried.Add(1)
			}
		}()
	}
	progress := func() *jobProgress {
		return &jobProgress{name: j.name, tried: int(tried.Load()), total: j.total, hits: int(hits.Load()), note: note.Load().(string)}
	}
	stopTick := make(chan struct{})
	go func() {
		t := time.NewTicker(300 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				send(ctx, msgs, msg{progress: progress()})
			case <-stopTick:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	err := j.each(func(n string) bool {
		select {
		case names <- n:
			return true
		case <-ctx.Done():
			return false
		}
	})
	close(names)
	wg.Wait()

	var notes []string
	if s := skipped.Load(); s > 0 {
		notes = append(notes, fmt.Sprintf("%d under wildcards skipped", s))
	}
	switch f := failed.Load(); {
	case f == 0 || ctx.Err() != nil:
		if f > 0 {
			notes = append(notes, fmt.Sprintf("%d lookups failed", f))
		}
	case f*retryMaxShare > tried.Load():
		notes = append(notes, fmt.Sprintf("%d of %d lookups failed, too many to retry: the DNS server is timing out or refusing, try --active-resolvers", f, tried.Load()))
	default:
		before := hits.Load()
		note.Store(fmt.Sprintf("retrying %d failed lookups", len(failedNames)))
		still := retry(ctx, failedNames, max(4, conc/4), check)
		found := hits.Load() - before
		s := fmt.Sprintf("%d lookups failed, retried: %d found, %d still failed", f, found, still+int(f)-len(failedNames))
		notes = append(notes, s)
	}
	close(stopTick)
	p := progress()
	send(ctx, msgs, msg{done: &sourceDone{name: j.name, active: true, err: err, dur: time.Since(start),
		tried: p.tried, total: p.total, hits: p.hits, note: strings.Join(notes, ", ")}})
}

// retry checks names again with fewer workers and returns how many still
// failed.
func retry(ctx context.Context, names []string, workers int, check func(string) error) int {
	ch := make(chan string)
	var still atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range ch {
				if err := check(n); err != nil && ctx.Err() == nil {
					still.Add(1)
				}
			}
		}()
	}
	for _, n := range names {
		select {
		case ch <- n:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(ch)
	wg.Wait()
	return int(still.Load())
}

// startActive launches the jobs that need no earlier results: zone checks
// and wordlist brute force at the root. It returns how many it started.
func startActive(ctx context.Context, cfg Config, cw *active.WildcardCache, emit func(Event), msgs chan<- msg) int {
	ac := cfg.Active
	root := cfg.Domain.Name

	emit(SourceEvent{Name: JobZone, Active: true, State: SourceRunning})
	go func() {
		t := time.Now()
		info := active.Zone(ctx, root, ac.Zone, func(name, technique string) {
			send(ctx, msgs, msg{finding: &source.Finding{Name: name, Source: technique}, job: JobZone})
		})
		emit(ZoneEvent{Info: info})
		var err error
		if info.Err != "" {
			err = fmt.Errorf("%s", info.Err)
		}
		send(ctx, msgs, msg{done: &sourceDone{name: JobZone, active: true, err: err, dur: time.Since(t), note: zoneNote(info)}})
	}()

	emit(SourceEvent{Name: JobBrute, Active: true, State: SourceRunning, Total: ac.Words.Len(), Note: ac.Words.Name})
	go func() {
		// First, because the checks below also look up missing names and
		// would each wait out their timeouts on such a resolver.
		if active.SlowForMissing(ctx, ac.Resolver, root) {
			servers := strings.Join(ac.Resolver.Servers(), ", ")
			emit(LogEvent{Time: time.Now(), Level: LevelWarn, Msg: "DNS server " + servers + " does not answer for names that do not exist under " + root +
				" (it times out instead of returning NXDOMAIN), so almost every wordlist lookup would fail. Brute force, recursion and permutations are off for this scan." +
				" Pick other DNS servers for active discovery: \"active DNS\" on the start screen, or --active-resolvers 1.1.1.1,9.9.9.9." +
				" systemd-resolved with DNSOverTLS=yes is one known cause."})
			send(ctx, msgs, msg{blockActive: true, done: &sourceDone{name: JobBrute, active: true,
				err: fmt.Errorf("%s times out on names that do not exist; brute force, recursion and permutations are off, use --active-resolvers (see Log)", servers)}})
			return
		}
		if lies, name := active.ResolverLies(ctx, ac.Resolver); lies {
			send(ctx, msgs, msg{blockActive: true, done: &sourceDone{name: JobBrute, active: true,
				err: fmt.Errorf("resolver answers for names that cannot exist (%s); brute force and permutations are disabled, use --active-resolvers", name)}})
			return
		}
		if cw.Is(ctx, root) {
			send(ctx, msgs, msg{done: &sourceDone{name: JobBrute, active: true, note: "skipped: *." + root + " is a wildcard"}})
			return
		}
		nodes := !active.FakesNoData(ctx, ac.Resolver, root)
		runCandidates(ctx, ac.Resolver, ac.Concurrency, candidateJob{
			name: JobBrute, source: SourceBrute, total: ac.Words.Len(), nodes: nodes,
			each: func(yield func(string) bool) error {
				return ac.Words.Each(func(w string) bool { return yield(w + "." + root) })
			},
		}, msgs)
	}()
	return 2
}

func zoneNote(z active.ZoneInfo) string {
	var parts []string
	allowed, refused := 0, 0
	for _, ns := range z.Nameservers {
		switch ns.AXFR {
		case active.AXFRAllowed:
			allowed++
		case active.AXFRRefused:
			refused++
		}
	}
	if allowed > 0 {
		parts = append(parts, fmt.Sprintf("AXFR ALLOWED by %d", allowed))
	} else if refused > 0 {
		parts = append(parts, fmt.Sprintf("AXFR refused by %d", refused))
	}
	parts = append(parts, "DNSSEC "+z.Denial)
	if z.Walkable {
		parts = append(parts, fmt.Sprintf("NSEC walked %d names (%s)", z.Walked, z.WalkNote))
	}
	return strings.Join(parts, ", ")
}

// nextStage starts the next round of active work once everything else is
// idle. Round 1 runs recursive brute force on busy sub-levels and the first
// permutation round; later rounds permute again only if the previous round
// found something. It returns the number of jobs started and whether any
// rounds remain.
func (a *aggregator) nextStage(ctx context.Context, cfg Config, wild *resolve.Wildcard, msgs chan<- msg) (int, bool) {
	ac := cfg.Active
	if ac == nil || a.activeBlocked || a.stage >= ac.PermuteRounds {
		return 0, false
	}
	a.stage++
	found := a.stageHits
	a.stageHits = 0
	started := 0
	cw := a.candWild
	skipWild := func(ctx context.Context, name string) bool {
		_, parent, _ := strings.Cut(name, ".")
		return parent != "" && cw.Is(ctx, parent)
	}

	if a.stage == 1 {
		if parents := a.busyParents(ac); len(parents) > 0 {
			words := active.BuiltinTop(ac.RecursiveWords)
			a.emit(SourceEvent{Name: JobRecursive, Active: true, State: SourceRunning, Total: len(parents) * words.Len(), Note: strings.Join(parents, ", ")})
			started++
			go runCandidates(ctx, ac.Resolver, ac.Concurrency, candidateJob{
				name: JobRecursive, source: SourceBrute, total: len(parents) * words.Len(), skip: skipWild,
				each: func(yield func(string) bool) error {
					for _, p := range parents {
						cont := true
						_ = words.Each(func(w string) bool { cont = yield(w + "." + p); return cont })
						if !cont {
							break
						}
					}
					return nil
				},
			}, msgs)
		}
	}

	if ac.Permute && (a.stage == 1 || found > 0) {
		cands := active.Permute(a.resolvedNames(), a.root, active.PermuteOptions{
			Max:   ac.MaxPermutations,
			Known: func(n string) bool { return a.hosts[n] != nil || a.tried[n] },
		})
		for _, c := range cands {
			a.tried[c] = true
		}
		if len(cands) > 0 {
			name := fmt.Sprintf("%s %d", JobPermute, a.stage)
			a.emit(SourceEvent{Name: name, Active: true, State: SourceRunning, Total: len(cands)})
			started++
			go runCandidates(ctx, ac.Resolver, ac.Concurrency, candidateJob{
				name: name, source: SourcePermute, total: len(cands), skip: skipWild,
				each: func(yield func(string) bool) error {
					for _, c := range cands {
						if !yield(c) {
							break
						}
					}
					return nil
				},
			}, msgs)
		}
	}
	return started, true
}

// resolvedNames are visible, resolved, non-wildcard hosts: the seeds for
// permutations.
func (a *aggregator) resolvedNames() []string {
	var out []string
	for _, n := range a.order {
		if h := a.hosts[n]; h.Status == resolve.StatusResolved && h.Wildcard == "" {
			out = append(out, n)
		}
	}
	return out
}

// busyParents are the sub-levels worth brute forcing: those one label below
// the root with at least RecursiveMin resolved hosts directly under them,
// busiest first, then names brute force saw existing without addresses
// (empty non-terminals such as internal.example.com).
func (a *aggregator) busyParents(ac *ActiveConfig) []string {
	count := map[string]int{}
	suffix := "." + a.root
	for _, n := range a.resolvedNames() {
		sub, ok := strings.CutSuffix(n, suffix)
		if !ok {
			continue
		}
		labels := strings.Split(sub, ".")
		if len(labels) == 2 {
			count[labels[1]+suffix]++
		}
	}
	var parents []string
	for p, c := range count {
		if c >= ac.RecursiveMin {
			parents = append(parents, p)
		}
	}
	sort.Slice(parents, func(i, j int) bool {
		if count[parents[i]] != count[parents[j]] {
			return count[parents[i]] > count[parents[j]]
		}
		return parents[i] < parents[j]
	})
	for _, n := range a.nodes {
		if !slices.Contains(parents, n) {
			parents = append(parents, n)
		}
	}
	return parents[:min(len(parents), ac.RecursiveParents)]
}

// mineResponse adds in-scope names that a probe saw: certificate SANs,
// redirect targets and names referenced in headers and bodies.
func (a *aggregator) mineResponse(h *Host) {
	if h.Web == nil {
		return
	}
	var names []string
	if t := h.Web.TLS; t != nil {
		names = append(names, t.SANs...)
	}
	for _, r := range h.Web.All() {
		names = append(names, r.Linked...)
		for _, hop := range r.Redirects {
			names = append(names, hostOf(hop.URL))
		}
		names = append(names, hostOf(r.FinalURL))
	}
	slices.Sort(names)
	for _, n := range slices.Compact(names) {
		if n != "" && n != h.Name {
			a.add(source.Finding{Name: n, Source: SourceMined}, "", false)
		}
	}
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

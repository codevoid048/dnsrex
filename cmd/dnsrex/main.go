// Command dnsrex discovers subdomains of a domain and reports what it finds.
//
//	dnsrex               open the TUI and enter a domain on the start screen
//	dnsrex example.com   open the TUI and scan immediately
//	dnsrex --json example.com   stream NDJSON instead (automatic when piped)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/term"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/asn"
	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/fetch"
	"github.com/codevoid048/dnsrex/internal/probe"
	"github.com/codevoid048/dnsrex/internal/rdap"
	"github.com/codevoid048/dnsrex/internal/report"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/source"
	"github.com/codevoid048/dnsrex/internal/store"
	"github.com/codevoid048/dnsrex/internal/target"
	"github.com/codevoid048/dnsrex/internal/tui"
)

// version is set by release builds (-ldflags "-X main.version=...").
var version = "0.7.0"

type options struct {
	json         bool
	noCache      bool
	noRDAP       bool
	resolvers    string
	concurrency  int
	qps          int
	dnsTimeout   time.Duration
	sources      string
	noProbe      bool
	ports        string
	probeConc    int
	perIP        int
	probeTimeout time.Duration
	outJSON      string
	outCSV       string
	active       bool
	wordlist     string
	noPermute    bool
	noMine       bool
	activeRes    string
	noHistory    bool
	dbPath       string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("dnsrex", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var o options
	fs.BoolVar(&o.json, "json", false, "print NDJSON events instead of the TUI (default when not a terminal)")
	fs.BoolVar(&o.noCache, "no-cache", false, "bypass the on-disk response cache")
	fs.BoolVar(&o.noRDAP, "no-rdap", false, "skip the RDAP registration lookup")
	fs.StringVar(&o.resolvers, "resolvers", "", "comma separated DNS servers (default: the system's DNS servers)")
	fs.IntVar(&o.concurrency, "concurrency", 50, "parallel host resolutions")
	fs.IntVar(&o.qps, "qps", 300, "maximum DNS queries per second")
	fs.DurationVar(&o.dnsTimeout, "dns-timeout", 3*time.Second, "timeout per DNS query attempt")
	fs.StringVar(&o.sources, "sources", "", "comma separated sources to use (crtsh,certspotter,shodan-ct,wayback,hackertarget,anubis,subdomain-center,thc); default all")
	fs.BoolVar(&o.noProbe, "no-probe", false, "do not send HTTP/TLS requests to discovered hosts")
	fs.StringVar(&o.ports, "ports", "", "extra ports to probe besides 443 and 80, e.g. 8080,8443")
	fs.IntVar(&o.probeConc, "probe-concurrency", 25, "hosts probed at once")
	fs.IntVar(&o.perIP, "per-ip", 4, "maximum concurrent connections to one IP address")
	fs.DurationVar(&o.probeTimeout, "probe-timeout", 15*time.Second, "timeout per HTTP request")
	fs.StringVar(&o.outJSON, "out", "", "write the full JSON report to this file when the scan ends")
	fs.StringVar(&o.outCSV, "csv", "", "write one CSV row per host to this file when the scan ends")
	fs.BoolVar(&o.active, "active", false, "brute force, permutations, AXFR and NSEC walk (domains you own only)")
	fs.StringVar(&o.wordlist, "wordlist", "", "brute force wordlist file (default: built-in 20k list)")
	fs.BoolVar(&o.noPermute, "no-permute", false, "with --active, skip permutations of found names")
	fs.BoolVar(&o.noMine, "no-mine", false, "do not follow names found in records, certificates and pages")
	fs.StringVar(&o.activeRes, "active-resolvers", "", "DNS servers for active discovery lookups (hits are re-checked)")
	fs.BoolVar(&o.noHistory, "no-history", false, "do not read or save scan history")
	fs.StringVar(&o.dbPath, "db", "", "history database (default: dnsrex/history.db in the user data folder, see README)")
	showVersion := fs.Bool("version", false, "print version and exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "dnsrex %s: subdomain discovery and probing with a terminal UI\n\n"+
			"usage:\n  dnsrex [flags]            start the TUI and enter a domain there\n"+
			"  dnsrex [flags] <domain>   start scanning immediately\n\n", version)
		fs.PrintDefaults()
		fmt.Fprintln(stderr, "\nenvironment:\n  CERTSPOTTER_API_KEY   optional Cert Spotter key for higher rate limits\n  HACKERTARGET_API_KEY  optional HackerTarget key for more than the free daily lookups")
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, "dnsrex", version)
		return 0
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return 2
	}
	var initial *target.Domain
	if fs.NArg() == 1 {
		d, err := target.ParseInput(fs.Arg(0))
		if err != nil {
			fmt.Fprintln(stderr, "dnsrex:", err)
			return 2
		}
		initial = &d
	}
	ports, err := probe.ParsePorts(o.ports)
	if err != nil {
		fmt.Fprintln(stderr, "dnsrex:", err)
		return 2
	}
	interactive := !o.json && isTerminal(os.Stdout) && isTerminal(os.Stdin)
	if !interactive && initial == nil {
		fmt.Fprintln(stderr, "dnsrex: a domain argument is required with --json or when output is not a terminal")
		return 2
	}

	rootCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var servers []string
	if o.resolvers != "" {
		servers = strings.Split(o.resolvers, ",")
	}
	res, err := resolve.New(resolve.Options{Servers: servers, Timeout: o.dnsTimeout, QPS: o.qps})
	if err != nil {
		fmt.Fprintln(stderr, "dnsrex:", err)
		return 1
	}

	// Fetch-layer notices (retries, rate limits) go to whichever output is
	// current: the NDJSON stream or the running scan's bridge.
	var emitMu sync.RWMutex
	logSink := func(engine.Event) {}
	setLogSink := func(f func(engine.Event)) {
		emitMu.Lock()
		logSink = f
		emitMu.Unlock()
	}

	cacheDir := ""
	if !o.noCache {
		if base, err := os.UserCacheDir(); err == nil {
			cacheDir = filepath.Join(base, "dnsrex", "http")
		}
	}
	fc := fetch.New(fetch.Options{
		CacheDir:  cacheDir,
		CacheTTL:  time.Hour,
		UserAgent: "dnsrex/" + version,
		Retries:   3,
		Logf: func(format string, args ...any) {
			emitMu.RLock()
			f := logSink
			emitMu.RUnlock()
			f(engine.LogEvent{Time: time.Now(), Level: engine.LevelWarn, Msg: fmt.Sprintf(format, args...)})
		},
	})
	allSources := source.Default(fc, source.Keys{
		CertSpotter:  os.Getenv("CERTSPOTTER_API_KEY"),
		HackerTarget: os.Getenv("HACKERTARGET_API_KEY"),
	})
	picked, err := pickSources(allSources, o.sources)
	if err != nil {
		fmt.Fprintln(stderr, "dnsrex:", err)
		return 2
	}
	// Flags give the initial settings; the start screen can change them.
	initSet := tui.Settings{Enabled: map[string]bool{}, Probe: !o.noProbe, Ports: ports,
		Mine: !o.noMine, Active: o.active, Wordlist: o.wordlist, Permute: !o.noPermute, Resolvers: o.activeRes}
	if o.wordlist != "" {
		if _, err := active.FromFile(o.wordlist); err != nil {
			fmt.Fprintln(stderr, "dnsrex: wordlist:", err)
			return 2
		}
	}
	// Candidate resolvers share the DNS rate cap with the main resolver
	// only when they are the same servers.
	candidateResolver := func(list string) (*resolve.Resolver, error) {
		if list == "" {
			return res, nil
		}
		return resolve.New(resolve.Options{Servers: strings.Split(list, ","), Timeout: o.dnsTimeout, QPS: o.qps})
	}
	if _, err := candidateResolver(o.activeRes); err != nil {
		fmt.Fprintln(stderr, "dnsrex:", err)
		return 2
	}
	for _, s := range allSources {
		initSet.Sources = append(initSet.Sources, s.Name())
	}
	for _, s := range picked {
		initSet.Enabled[s.Name()] = true
	}
	cymru := asn.NewCymru(res)

	// History: optional; a broken database warns and the scan goes on.
	var db *store.Store
	if !o.noHistory {
		path := o.dbPath
		if path == "" {
			path, err = store.DefaultPath()
		}
		if err == nil {
			db, err = store.Open(path)
		}
		if err != nil {
			fmt.Fprintln(stderr, "dnsrex: history disabled:", err)
			db = nil
		} else {
			defer db.Close()
		}
	}
	// history loads the baseline and names to re-check for d.
	history := func(d target.Domain) (*store.Baseline, []store.ScanInfo, []string) {
		if db == nil {
			return nil, nil, nil
		}
		ctx, cancel := context.WithTimeout(rootCtx, 10*time.Second)
		defer cancel()
		base, err := db.Baseline(ctx, d.Name)
		if err != nil {
			fmt.Fprintln(stderr, "dnsrex: history:", err)
		}
		scans, _ := db.Scans(ctx, d.Name, store.KeepScans)
		seeds, _ := db.KnownNames(ctx, d.Name, 50_000)
		return base, scans, seeds
	}
	// record saves a scan to history while it runs: once at the start,
	// every 20 seconds, and a final time from the returned function, so a
	// crash or kill keeps everything up to the last save.
	record := func(c *report.Collector, activeRan bool) (finish func()) {
		if db == nil {
			return func() {}
		}
		write := func(f func(ctx context.Context) error) bool {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := f(ctx); err != nil {
				fmt.Fprintln(stderr, "dnsrex: saving history:", err)
				return false
			}
			return true
		}
		var id int64
		if !write(func(ctx context.Context) (err error) { id, err = db.Begin(ctx, c.Snapshot(), activeRan); return }) {
			return func() {}
		}
		stop := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			t := time.NewTicker(20 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-t.C:
					write(func(ctx context.Context) error { return db.Update(ctx, id, c.Snapshot(), false) })
				case <-stop:
					return
				}
			}
		}()
		return func() {
			close(stop)
			<-done
			write(func(ctx context.Context) error { return db.Update(ctx, id, c.Snapshot(), true) })
		}
	}
	diffOf := func(base *store.Baseline, c *report.Collector) store.Changes {
		doc := c.Snapshot()
		hosts := make(map[string]*engine.Host, len(doc.Hosts))
		for i := range doc.Hosts {
			hosts[doc.Hosts[i].Name] = &doc.Hosts[i]
		}
		cur, final := store.SnapAll(hosts)
		return store.Diff(base, cur, final, doc.Complete)
	}

	newConfig := func(d target.Domain, set tui.Settings, seeds []string) engine.Config {
		var srcs []source.Source
		for _, s := range allSources {
			if set.Enabled[s.Name()] {
				srcs = append(srcs, s)
			}
		}
		cfg := engine.Config{
			Domain:           d,
			Sources:          srcs,
			Resolver:         res,
			ASN:              cymru,
			Concurrency:      o.concurrency,
			ProbeConcurrency: o.probeConc,
			Mine:             set.Mine,
			Seeds:            seeds,
		}
		if set.Active {
			ac := &engine.ActiveConfig{Permute: set.Permute}
			if r, err := candidateResolver(set.Resolvers); err == nil {
				ac.Resolver = r
			}
			if set.Wordlist != "" {
				// Validated when set; a file changed since then falls back
				// to the built-in list rather than failing the scan.
				if w, err := active.FromFile(set.Wordlist); err == nil {
					ac.Words = w
				}
			}
			cfg.Active = ac
		}
		if !o.noRDAP {
			cfg.RDAP = &rdap.Client{Fetch: fc}
		}
		if set.Probe {
			cfg.Prober = probe.New(probe.Options{
				Root:      d.Name,
				PerIP:     o.perIP,
				Timeout:   o.probeTimeout,
				Ports:     set.Ports,
				UserAgent: "dnsrex/" + version,
			})
		}
		return cfg
	}
	scan := func(ctx context.Context, d target.Domain, set tui.Settings, seeds []string, emit func(engine.Event)) engine.Summary {
		return engine.Run(ctx, newConfig(d, set, seeds), emit)
	}
	writeReports := func(c *report.Collector) {
		d := c.Snapshot()
		if o.outJSON != "" {
			if err := report.WriteFile(o.outJSON, func(w io.Writer) error { return report.WriteJSON(w, d) }); err != nil {
				fmt.Fprintln(stderr, "dnsrex:", err)
			}
		}
		if o.outCSV != "" {
			if err := report.WriteFile(o.outCSV, func(w io.Writer) error { return report.WriteCSV(w, d, time.Now()) }); err != nil {
				fmt.Fprintln(stderr, "dnsrex:", err)
			}
		}
	}

	if !interactive {
		collector := report.NewCollector(*initial, version)
		enc := json.NewEncoder(stdout)
		var encMu sync.Mutex
		write := func(e engine.Event) {
			encMu.Lock()
			defer encMu.Unlock()
			_ = enc.Encode(struct {
				Type string       `json:"type"`
				Data engine.Event `json:"data"`
			}{engine.Type(e), e})
		}
		setLogSink(write)
		base, _, seeds := history(*initial)
		finish := record(collector, initSet.Active)
		sum := scan(rootCtx, *initial, initSet, seeds, func(e engine.Event) {
			collector.Emit(e)
			// Hosts are written once, when final, to keep the stream small.
			if he, ok := e.(engine.HostEvent); ok && !he.Final {
				return
			}
			write(e)
		})
		finish()
		if base != nil {
			ch := diffOf(base, collector)
			encMu.Lock()
			_ = enc.Encode(struct {
				Type string `json:"type"`
				Data any    `json:"data"`
			}{"diff", struct {
				Since   time.Time     `json:"since"`
				Changes store.Changes `json:"changes"`
			}{base.Scan.StartedAt.UTC(), ch}})
			encMu.Unlock()
		}
		writeReports(collector)
		return exitCode(sum)
	}

	// Interactive: the app asks for a domain (or uses the argument) and
	// calls start for every scan. Each scan gets its own context,
	// collector and event bridge.
	type running struct {
		dom       target.Domain
		collector *report.Collector
		base      *store.Baseline
		sum       chan engine.Summary
		cancel    func()
	}
	var mu sync.Mutex
	scans := map[int]*running{}
	var p *tea.Program
	start := func(d target.Domain, set tui.Settings, id int, m *tui.Model) func() {
		ctx, cancel := context.WithCancel(rootCtx)
		col := report.NewCollector(d, version)
		m.SetExporter(func() ([]string, error) {
			return report.Export(col, report.DefaultBase(d.Name, time.Now()))
		})
		base, past, seeds := history(d)
		m.SetHistory(base, past, db == nil)
		bridge := tui.NewBridge(p, 80*time.Millisecond, id)
		setLogSink(bridge.Emit)
		r := &running{dom: d, collector: col, base: base, sum: make(chan engine.Summary, 1), cancel: cancel}
		mu.Lock()
		scans[id] = r
		mu.Unlock()
		go func() {
			finish := record(col, set.Active)
			sum := scan(ctx, d, set, seeds, func(e engine.Event) {
				col.Emit(e)
				bridge.Emit(e)
			})
			finish() // before r.sum so quitting waits for the final save
			r.sum <- sum
		}()
		return cancel
	}
	checkWordlist := func(path string) (string, error) {
		if path == "" {
			return active.Builtin().Name, nil
		}
		w, err := active.FromFile(path)
		if err != nil {
			return "", err
		}
		return w.Name, nil
	}
	checkResolvers := func(list string) error {
		_, err := candidateResolver(list)
		return err
	}
	var recent []string
	if db != nil {
		recent, _ = db.Recent(rootCtx, 20)
	}
	opts := tui.AppOptions{Start: start, Initial: initial, Settings: initSet, Info: infoLines(o, res),
		CheckWordlist: checkWordlist, CheckResolvers: checkResolvers, History: recent}
	if db != nil {
		opts.Recent = func() []tui.RecentScan {
			ctx, cancel := context.WithTimeout(rootCtx, 5*time.Second)
			defer cancel()
			latest, err := db.Latest(ctx, 8)
			if err != nil {
				return nil
			}
			out := make([]tui.RecentScan, 0, len(latest))
			for _, sc := range latest {
				out = append(out, tui.RecentScan{Domain: sc.Domain, Detail: sc.Describe()})
			}
			return out
		}
		opts.Open = func(domain string, m *tui.Model) error {
			ctx, cancel := context.WithTimeout(rootCtx, 10*time.Second)
			defer cancel()
			all, err := db.Scans(ctx, domain, store.KeepScans)
			if err != nil {
				return err
			}
			if len(all) == 0 {
				return fmt.Errorf("no saved scan of %s", domain)
			}
			doc, err := db.Report(ctx, all[0].ID)
			if err != nil {
				return err
			}
			base, err := db.BaselineBefore(ctx, domain, all[0].ID)
			if err != nil {
				return err
			}
			m.SetHistory(base, all[1:], false)
			m.LoadSaved(*doc)
			saved := *doc
			m.SetExporter(func() ([]string, error) {
				return report.ExportDoc(saved, report.DefaultBase(domain, time.Now()))
			})
			return nil
		}
	}
	app := tui.NewApp(opts)
	p = tea.NewProgram(app, tea.WithContext(rootCtx))
	if _, err := p.Run(); err != nil && !errors.Is(err, tea.ErrProgramKilled) && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(stderr, "dnsrex: tui:", err)
	}

	// Only the scan on screen at quit time is summarised and reported;
	// quitting from the start screen means none was wanted.
	mu.Lock()
	r := scans[app.ScanID()]
	for _, s := range scans {
		s.cancel()
	}
	mu.Unlock()
	if r == nil {
		return 0
	}
	var sum engine.Summary
	select {
	case sum = <-r.sum:
	case <-time.After(3 * time.Second):
		sum.Cancelled = true
	}
	writeReports(r.collector)
	printSummary(stdout, r.dom, sum)
	if r.base != nil {
		fmt.Fprintf(stdout, "since %s: %s\n", r.base.Scan.StartedAt.Local().Format("2006-01-02 15:04"), diffOf(r.base, r.collector).Summary())
	}
	return exitCode(sum)
}

// infoLines are the settings only flags can change, shown read-only.
func infoLines(o options, res *resolve.Resolver) []string {
	lines := []string{
		"resolvers    " + strings.Join(res.Servers(), ", "),
		fmt.Sprintf("limits       %d qps DNS, %d probes at once, %d per IP", o.qps, o.probeConc, o.perIP),
	}
	if o.outJSON != "" || o.outCSV != "" {
		lines = append(lines, "reports      "+strings.TrimSpace(o.outJSON+" "+o.outCSV))
	}
	return lines
}

func pickSources(all []source.Source, want string) ([]source.Source, error) {
	if want == "" {
		return all, nil
	}
	byName := map[string]source.Source{}
	var names []string
	for _, s := range all {
		byName[s.Name()] = s
		names = append(names, s.Name())
	}
	var out []source.Source
	for _, n := range strings.Split(want, ",") {
		n = strings.TrimSpace(n)
		s, ok := byName[n]
		if !ok {
			return nil, fmt.Errorf("unknown source %q (available: %s)", n, strings.Join(names, ", "))
		}
		out = append(out, s)
	}
	return out, nil
}

// exitCode: 0 when at least one external source worked, 1 otherwise.
func exitCode(s engine.Summary) int {
	if len(s.SourcesOK) == 0 {
		return 1
	}
	return 0
}

func printSummary(w io.Writer, d target.Domain, s engine.Summary) {
	if s.Duration == 0 && s.Hosts == 0 {
		fmt.Fprintf(w, "dnsrex %s: scan stopped before results were collected\n", d.Name)
		return
	}
	var parts []string
	keys := make([]string, 0, len(s.ByStatus))
	for k := range s.ByStatus {
		keys = append(keys, string(k))
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, s.ByStatus[resolve.Status(k)]))
	}
	state := "finished"
	switch {
	case s.Cancelled:
		state = "stopped early"
	}
	fmt.Fprintf(w, "dnsrex %s: %s in %s, %d hosts (%s)", d.Name, state, s.Duration.Round(100*time.Millisecond), s.Hosts, strings.Join(parts, ", "))
	if s.Web > 0 {
		fmt.Fprintf(w, ", %d web", s.Web)
	}
	if s.TLSIssues > 0 {
		fmt.Fprintf(w, ", %d TLS issues", s.TLSIssues)
	}
	if s.WildcardHosts > 0 {
		fmt.Fprintf(w, ", %d wildcard matches", s.WildcardHosts)
	}
	fmt.Fprintln(w)
	if len(s.SourcesFailed) > 0 {
		fmt.Fprintf(w, "failed sources: %s\n", strings.Join(s.SourcesFailed, ", "))
	}
}

func isTerminal(f *os.File) bool { return term.IsTerminal(f.Fd()) }

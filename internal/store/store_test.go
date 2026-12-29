package store

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/probe"
	"github.com/codevoid048/dnsrex/internal/report"
	"github.com/codevoid048/dnsrex/internal/resolve"
)

func host(name string, st resolve.Status, ips ...string) engine.Host {
	h := engine.Host{Name: name, Sources: []string{"crtsh"}, Host: resolve.Host{Status: st}}
	for _, ip := range ips {
		h.IPv4 = append(h.IPv4, netip.MustParseAddr(ip))
	}
	return h
}

func web(h engine.Host, status int, title, sha, issuer string, tech ...string) engine.Host {
	r := &probe.Response{Status: status, Title: title}
	for _, t := range tech {
		r.Tech = append(r.Tech, probe.Tech{Name: t})
	}
	h.Web = &probe.Result{HTTPS: r, TLS: &probe.TLSInfo{Valid: true, SHA256: sha, IssuerOrg: issuer, NotAfter: time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)}}
	return h
}

func doc(domain string, at time.Time, complete bool, hosts ...engine.Host) report.Document {
	return report.Document{SchemaVersion: report.SchemaVersion, Tool: "dnsrex", ToolVersion: "test", Domain: domain,
		StartedAt: at, FinishedAt: at.Add(time.Minute), Complete: complete, Hosts: hosts}
}

func open(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sub", "history.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, path
}

func TestOpenIsPrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix permission bits")
	}
	_, path := open(t)
	st, _ := os.Stat(path)
	dir, _ := os.Stat(filepath.Dir(path))
	if st.Mode().Perm() != 0o600 || dir.Mode().Perm() != 0o700 {
		t.Fatalf("file %v dir %v", st.Mode().Perm(), dir.Mode().Perm())
	}
}

func TestSaveBaselineAndHistory(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	if b, err := s.Baseline(ctx, "example.com"); b != nil || err != nil {
		t.Fatalf("empty store baseline: %v %v", b, err)
	}
	s.Save(ctx, doc("example.com", t0, true, host("www.example.com", resolve.StatusResolved, "192.0.2.1"), host("old.example.com", resolve.StatusResolved, "192.0.2.9")), false)
	s.Save(ctx, doc("example.com", t0.Add(24*time.Hour), true, host("www.example.com", resolve.StatusResolved, "192.0.2.1")), true)
	// A partial scan must never become the baseline.
	s.Save(ctx, doc("example.com", t0.Add(48*time.Hour), false, host("partial.example.com", resolve.StatusResolved, "192.0.2.5")), false)
	s.Save(ctx, doc("other.org", t0.Add(72*time.Hour), true, host("other.org", resolve.StatusResolved, "192.0.2.7")), false)

	b, err := s.Baseline(ctx, "example.com")
	if err != nil || b == nil {
		t.Fatal(err)
	}
	if !b.Scan.StartedAt.Equal(t0.Add(24*time.Hour)) || !b.Scan.Active || len(b.Hosts) != 1 {
		t.Fatalf("baseline scan %+v hosts %d", b.Scan, len(b.Hosts))
	}
	if !b.FirstSeen["www.example.com"].Equal(t0) || b.Seen["www.example.com"] != 2 || b.Seen["partial.example.com"] != 1 {
		t.Errorf("first seen %v seen %v", b.FirstSeen, b.Seen)
	}
	names, _ := s.KnownNames(ctx, "example.com", 100)
	slices.Sort(names)
	if !slices.Equal(names, []string{"old.example.com", "partial.example.com", "www.example.com"}) {
		t.Errorf("known = %v", names)
	}
	scans, _ := s.Scans(ctx, "example.com", 10)
	if len(scans) != 3 || scans[0].Complete || !strings.Contains(scans[0].Describe(), "partial") {
		t.Errorf("scans = %+v", scans)
	}
	recent, _ := s.Recent(ctx, 10)
	if !slices.Equal(recent, []string{"other.org", "example.com"}) {
		t.Errorf("recent = %v", recent)
	}
	latest, _ := s.Latest(ctx, 10)
	if len(latest) != 2 || latest[0].Domain != "other.org" || latest[1].Domain != "example.com" || latest[1].Complete {
		t.Errorf("latest = %+v", latest)
	}
	// The second scan compared with what came before it: only the first.
	before, _ := s.BaselineBefore(ctx, "example.com", scans[1].ID)
	if before == nil || !before.Scan.StartedAt.Equal(t0) || before.Seen["www.example.com"] != 1 {
		t.Errorf("baseline before = %+v", before)
	}
	if b, _ := s.BaselineBefore(ctx, "example.com", scans[2].ID); b != nil {
		t.Errorf("first scan has no baseline, got %+v", b.Scan)
	}
	full, err := s.Report(ctx, scans[1].ID)
	if err != nil || full.Domain != "example.com" || len(full.Hosts) != 1 {
		t.Errorf("report: %v %+v", err, full)
	}
}

func TestPrune(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	t0 := time.Now().Add(-1000 * time.Hour)
	for i := 0; i < KeepScans+5; i++ {
		if _, err := s.Save(ctx, doc("example.com", t0.Add(time.Duration(i)*time.Hour), true, host("www.example.com", resolve.StatusResolved, "192.0.2.1")), false); err != nil {
			t.Fatal(err)
		}
	}
	scans, _ := s.Scans(ctx, "example.com", 1000)
	if len(scans) != KeepScans {
		t.Fatalf("kept %d scans", len(scans))
	}
	var orphans int
	s.db.QueryRow(`SELECT COUNT(*) FROM hosts WHERE scan_id NOT IN (SELECT id FROM scans)`).Scan(&orphans)
	if orphans != 0 {
		t.Errorf("%d orphan host rows", orphans)
	}
}

func TestRefusesNewerSchema(t *testing.T) {
	s, path := open(t)
	s.db.Exec(`PRAGMA user_version = 99`)
	s.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("err = %v", err)
	}
}

func TestDiff(t *testing.T) {
	base := &Baseline{Hosts: map[string]HostSnap{}, FirstSeen: map[string]time.Time{}}
	put := func(h engine.Host) {
		base.Hosts[h.Name] = Snap(&h)
		base.FirstSeen[h.Name] = time.Now()
	}
	put(web(host("www.example.com", resolve.StatusResolved, "192.0.2.1"), 200, "Home", "aa", "Let's Encrypt", "Nginx"))
	put(host("gone.example.com", resolve.StatusResolved, "192.0.2.2"))
	put(host("back.example.com", resolve.StatusNXDomain))
	put(host("same.example.com", resolve.StatusResolved, "192.0.2.3"))
	put(host("unreached.example.com", resolve.StatusResolved, "192.0.2.4"))

	cur := map[string]*engine.Host{}
	add := func(h engine.Host) { cur[h.Name] = &h }
	add(web(host("www.example.com", resolve.StatusResolved, "192.0.2.1", "192.0.2.8"), 503, "Home", "bb", "Let's Encrypt", "Nginx", "PHP"))
	add(host("gone.example.com", resolve.StatusNXDomain))
	add(host("back.example.com", resolve.StatusResolved, "192.0.2.6"))
	add(host("same.example.com", resolve.StatusResolved, "192.0.2.3"))
	add(host("fresh.example.com", resolve.StatusResolved, "192.0.2.7"))
	add(host("deadnew.example.com", resolve.StatusNXDomain)) // new but dead: noise, not reported
	pending := host("unreached.example.com", resolve.StatusPending)
	cur[pending.Name] = &pending

	snaps, final := SnapAll(cur)
	ch := Diff(base, snaps, final, false)
	names := func(l []Change) []string {
		var out []string
		for _, c := range l {
			out = append(out, c.Name)
		}
		return out
	}
	if !slices.Equal(names(ch.New), []string{"fresh.example.com"}) || !slices.Equal(names(ch.Back), []string{"back.example.com"}) ||
		!slices.Equal(names(ch.Gone), []string{"gone.example.com"}) || !slices.Equal(names(ch.Changed), []string{"www.example.com"}) {
		t.Fatalf("diff = %+v", ch)
	}
	d := strings.Join(ch.Changed[0].Details, " | ")
	for _, want := range []string{"addresses +192.0.2.8", "HTTP 200 → 503", "certificate renewed", "tech +PHP"} {
		if !strings.Contains(d, want) {
			t.Errorf("details %q missing %q", d, want)
		}
	}
	if ch.Summary() != "1 new, 1 back, 1 gone, 1 changed" {
		t.Errorf("summary = %q", ch.Summary())
	}
	// A complete scan that never saw a previously live host reports it gone;
	// a partial one does not.
	delete(snaps, "unreached.example.com")
	if g := Diff(base, snaps, final, true).Gone; len(g) != 2 {
		t.Errorf("complete scan gone = %v", names(g))
	}
	if g := Diff(base, snaps, final, false).Gone; len(g) != 1 {
		t.Errorf("partial scan gone = %v", names(g))
	}
	if Diff(nil, snaps, final, true).Total() != 0 {
		t.Error("no baseline should mean no changes")
	}
}

func TestSaveWhileScanning(t *testing.T) {
	s, _ := open(t)
	ctx := context.Background()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	d := doc("example.com", t0, false)
	d.FinishedAt = time.Time{}
	id, err := s.Begin(ctx, d, true)
	if err != nil {
		t.Fatal(err)
	}
	// Midway: two hosts so far. Not final, so not a baseline yet.
	d.Hosts = []engine.Host{host("www.example.com", resolve.StatusResolved, "192.0.2.1"), host("api.example.com", resolve.StatusResolved, "192.0.2.2")}
	if err := s.Update(ctx, id, d, false); err != nil {
		t.Fatal(err)
	}
	scans, _ := s.Scans(ctx, "example.com", 10)
	if len(scans) != 1 || scans[0].Hosts != 2 || !scans[0].FinishedAt.IsZero() || !strings.Contains(scans[0].Describe(), "running or interrupted") {
		t.Fatalf("midway scan = %+v %q", scans, scans[0].Describe())
	}
	if full, err := s.Report(ctx, id); err != nil || len(full.Hosts) != 2 {
		t.Errorf("midway report: %v", err)
	}
	if b, _ := s.Baseline(ctx, "example.com"); b != nil {
		t.Error("a scan still running must not be the baseline")
	}
	// Final save of a complete scan.
	d.Complete, d.FinishedAt = true, t0.Add(time.Hour)
	d.Hosts = d.Hosts[:1]
	if err := s.Update(ctx, id, d, true); err != nil {
		t.Fatal(err)
	}
	b, _ := s.Baseline(ctx, "example.com")
	if b == nil || len(b.Hosts) != 1 || !b.Scan.FinishedAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("baseline after final save = %+v", b)
	}
	var rows int
	s.db.QueryRow(`SELECT COUNT(*) FROM hosts WHERE scan_id = ?`, id).Scan(&rows)
	if rows != 1 {
		t.Errorf("host rows = %d, old rows must be replaced", rows)
	}
}

func TestDefaultPath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_DATA_HOME", dir)
	if p, err := DefaultPath(); err != nil || p != filepath.Join(dir, "dnsrex", "history.db") {
		t.Errorf("with XDG_DATA_HOME: %q %v", p, err)
	}
	t.Setenv("XDG_DATA_HOME", "")
	p, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(".local", "share", "dnsrex", "history.db")
	if runtime.GOOS == "windows" {
		want = filepath.Join(os.Getenv("LocalAppData"), "dnsrex", "history.db")
	}
	if !strings.HasSuffix(p, want) {
		t.Errorf("default path %q, want it to end in %q", p, want)
	}
}

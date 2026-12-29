package tui

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/probe"
	"github.com/codevoid048/dnsrex/internal/rdap"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/store"
	"github.com/codevoid048/dnsrex/internal/target"
)

func host(name string, st resolve.Status, ips ...string) engine.Host {
	h := engine.Host{Name: name, Sources: []string{"crtsh"}, Host: resolve.Host{Status: st}}
	for _, ip := range ips {
		h.IPv4 = append(h.IPv4, netip.MustParseAddr(ip))
	}
	return h
}

func batch(e ...engine.Event) eventsMsg { return eventsMsg{events: e} }

func seeded() *Model {
	m := New(target.Domain{Name: "example.com", Registrable: "example.com"}, func() {})
	wild := host("x.dev.example.com", resolve.StatusResolved, "1.1.1.9")
	wild.Wildcard = "*.dev.example.com"
	dangling := host("old.example.com", resolve.StatusNXDomain)
	dangling.Dangling, dangling.CNAMEs = true, []string{"gone.herokuapp.com"}
	evs := batch(
		engine.SourceEvent{Name: "crtsh", State: engine.SourceDone, Count: 5},
		engine.SourceEvent{Name: "certspotter", State: engine.SourceFailed, Err: "http 429"},
		engine.HostEvent{Host: host("www.example.com", resolve.StatusResolved, "1.1.1.2")},
		engine.HostEvent{Host: host("api.example.com", resolve.StatusResolved, "1.1.1.1")},
		engine.HostEvent{Host: host("example.com", resolve.StatusResolved, "1.1.1.3")},
		engine.HostEvent{Host: host("v1.api.example.com", resolve.StatusPending)},
		engine.HostEvent{Host: wild},
		engine.HostEvent{Host: dangling},
		engine.RDAPEvent{Info: &rdap.Info{Domain: "example.com", Registrar: "Reg Inc", Expires: time.Now().Add(20 * 24 * time.Hour)}},
		engine.RecordsEvent{Records: resolve.DomainRecords{TXT: []string{"v=spf1 ~all"}, DMARC: []string{"v=DMARC1; p=none"}}},
		engine.LogEvent{Time: time.Now(), Level: engine.LevelWarn, Msg: "retry 1/3 for crt.sh"},
	)
	m.Update(tea.WindowSizeMsg{Width: 140, Height: 40})
	m.Update(evs)
	return m
}

func key(m *Model, k string) {
	var msg tea.KeyPressMsg
	switch k {
	case "esc":
		msg = tea.KeyPressMsg{Code: tea.KeyEscape}
	case "enter":
		msg = tea.KeyPressMsg{Code: tea.KeyEnter}
	case "tab":
		msg = tea.KeyPressMsg{Code: tea.KeyTab}
	case "left":
		msg = tea.KeyPressMsg{Code: tea.KeyLeft}
	case "right":
		msg = tea.KeyPressMsg{Code: tea.KeyRight}
	default:
		r := []rune(k)[0]
		msg = tea.KeyPressMsg{Code: r, Text: k}
	}
	m.Update(msg)
}

func TestHierarchicalSortAndWildcardHidden(t *testing.T) {
	m := seeded()
	want := []string{"example.com", "api.example.com", "v1.api.example.com", "old.example.com", "www.example.com"}
	if !slices.Equal(m.view, want) {
		t.Fatalf("view = %v\nwant  %v", m.view, want)
	}
	key(m, "w")
	if !slices.Contains(m.view, "x.dev.example.com") {
		t.Fatalf("w should reveal wildcard host: %v", m.view)
	}
}

func TestFilterAndStatus(t *testing.T) {
	m := seeded()
	key(m, "/")
	for _, r := range "api" {
		key(m, string(r))
	}
	if !slices.Equal(m.view, []string{"api.example.com", "v1.api.example.com"}) {
		t.Fatalf("filter view = %v", m.view)
	}
	key(m, "esc")
	if len(m.view) != 5 {
		t.Fatalf("esc should clear filter, view = %v", m.view)
	}
	key(m, "f") // live
	for _, n := range m.view {
		if m.hosts[n].Status != resolve.StatusResolved {
			t.Fatalf("live filter shows %s", n)
		}
	}
	key(m, "f") // web: nothing probed in the fixture
	if len(m.view) != 0 {
		t.Fatalf("web filter = %v", m.view)
	}
	key(m, "f") // dead
	if !slices.Equal(m.view, []string{"old.example.com"}) {
		t.Fatalf("dead filter = %v", m.view)
	}
	key(m, "f") // pending
	key(m, "f") // flagged
	if !slices.Contains(m.view, "old.example.com") {
		t.Fatalf("flagged should include dangling: %v", m.view)
	}
}

func TestSelectionSticksAcrossUpdates(t *testing.T) {
	m := seeded()
	key(m, "j")
	key(m, "j")
	sel := m.selName
	m.Update(batch(engine.HostEvent{Host: host("aaa.example.com", resolve.StatusResolved, "1.1.1.4")}))
	if m.selName != sel || m.view[m.cursor] != sel {
		t.Fatalf("selection moved from %s to %s", sel, m.view[m.cursor])
	}
}

func TestSortCycleByIP(t *testing.T) {
	m := seeded()
	key(m, "s") // name
	if !slices.IsSorted(m.view) {
		t.Fatalf("name sort not alphabetical: %v", m.view)
	}
	key(m, "s") // status
	key(m, "s") // http
	key(m, "s") // ip
	// 1.1.1.1 sorts first
	if m.view[0] != "api.example.com" {
		t.Fatalf("ip sort first = %s (%v)", m.view[0], m.view)
	}
}

func TestViewsRenderAtManySizes(t *testing.T) {
	m := seeded()
	for _, sz := range [][2]int{{0, 0}, {20, 5}, {60, 12}, {80, 24}, {109, 30}, {110, 30}, {200, 60}} {
		m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		for tb := range tabNames {
			m.tab = tab(tb)
			for _, zoom := range []bool{false, true} {
				m.zoom = zoom
				out := m.View().Content
				if sz[0] >= minWidth && sz[1] >= minHeight {
					lines := strings.Split(out, "\n")
					if len(lines) != sz[1] {
						t.Errorf("%dx%d tab %d: %d lines", sz[0], sz[1], tb, len(lines))
					}
					for i, l := range lines {
						if w := ansi.StringWidth(l); w > sz[0] {
							t.Errorf("%dx%d tab %d line %d width %d", sz[0], sz[1], tb, i, w)
						}
					}
				}
			}
		}
	}
	m.zoom = false
	m.showHelp = true
	m.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	if !strings.Contains(m.View().Content, "press any key") {
		t.Error("help overlay missing")
	}
}

func TestDomainViewContent(t *testing.T) {
	m := seeded()
	m.tab = tabDomain
	out := ansi.Strip(m.View().Content)
	for _, want := range []string{"Reg Inc", "soft fail", "p=none", "none, any CA may issue", "*.dev.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("domain view missing %q", want)
		}
	}
}

func TestQuitCancelsScan(t *testing.T) {
	cancelled := false
	m := New(target.Domain{Name: "example.com"}, func() { cancelled = true })
	_, cmd := m.Update(tea.KeyPressMsg{Code: 'q', Text: "q"})
	if !cancelled || cmd == nil {
		t.Fatal("q must cancel the scan and quit")
	}
}

func TestRowsFillInnerWidthExactly(t *testing.T) {
	m := seeded()
	for _, inner := range []int{40, 56, 76, 80, 120} {
		c := layoutCols(inner)
		for i, n := range m.view {
			row := m.row(m.hosts[n], c, inner, i == 0)
			if w := ansi.StringWidth(row); w != inner {
				t.Errorf("inner %d row %q width %d", inner, ansi.Strip(row), w)
			}
			if strings.Contains(ansi.Strip(row), "…") {
				t.Errorf("inner %d row truncated: %q", inner, ansi.Strip(row))
			}
		}
	}
	if layoutCols(96).prov == 0 {
		t.Error("hosting column should fit at 100 columns")
	}
	if layoutCols(76).addr == 0 {
		t.Error("address column should fit at 80 columns")
	}
	if layoutCols(140).title == 0 {
		t.Error("title column should appear on wide terminals")
	}
}

func webHost(name string, status int, tech ...string) engine.Host {
	h := host(name, resolve.StatusResolved, "1.1.1.5")
	h.Probe = engine.ProbeDone
	r := &probe.Response{URL: "https://" + name + "/", Status: status, Title: name + " home"}
	for _, t := range tech {
		r.Tech = append(r.Tech, probe.Tech{Name: t, Categories: []string{"Web servers"}})
	}
	h.Web = &probe.Result{HTTPS: r, TLS: &probe.TLSInfo{Valid: false, Problem: probe.TLSExpired, NotAfter: time.Now().Add(-48 * time.Hour)}}
	return h
}

func seededWeb() *Model {
	m := seeded()
	m.Update(batch(
		engine.HostEvent{Host: webHost("shop.example.com", 200, "Nginx", "WordPress"), Final: true},
		engine.HostEvent{Host: webHost("blog.example.com", 200, "WordPress"), Final: true},
		engine.HostEvent{Host: webHost("err.example.com", 503, "Nginx"), Final: true},
	))
	return m
}

func TestInsightsAndTechFilter(t *testing.T) {
	m := seededWeb()
	key(m, "5")
	out := ansi.Strip(m.View().Content)
	for _, want := range []string{"Technologies", "WordPress", "Nginx", "Findings", "expired", "503"} {
		if !strings.Contains(out, want) {
			t.Errorf("insights missing %q", want)
		}
	}
	techs := m.techStats()
	if len(techs) != 2 || techs[0].hosts != 2 {
		t.Fatalf("techStats = %+v", techs)
	}
	target := techs[1].name
	key(m, "j")
	key(m, "enter")
	if m.tab != tabHosts || m.techFilter != target {
		t.Fatalf("enter should filter hosts by %s (tab %d filter %q)", target, m.tab, m.techFilter)
	}
	for _, h := range m.view {
		if !hostHasTech(m.hosts[h], target) {
			t.Errorf("%s shown but does not run %s", h, target)
		}
	}
	if len(m.view) != 2 {
		t.Errorf("view = %v", m.view)
	}
	key(m, "esc")
	if m.techFilter != "" {
		t.Error("esc should clear the tech filter")
	}
}

func TestExportKey(t *testing.T) {
	m := seededWeb()
	calls := 0
	m.SetExporter(func() ([]string, error) { calls++; return []string{"a.json", "a.csv"}, nil })
	for _, tb := range []string{"1", "5"} {
		key(m, tb)
		key(m, "e")
	}
	if calls != 2 || !strings.Contains(ansi.Strip(m.View().Content), "exported a.json, a.csv") {
		t.Fatalf("calls %d footer %q", calls, ansi.Strip(m.View().Content))
	}
	m.SetExporter(func() ([]string, error) { return nil, errors.New("disk full") })
	key(m, "e")
	if !strings.Contains(ansi.Strip(m.View().Content), "export failed: disk full") {
		t.Error("export error not shown")
	}
	// e typed into the filter is text, not an export.
	key(m, "1")
	key(m, "/")
	key(m, "e")
	if m.filter.Value() != "e" {
		t.Errorf("filter = %q", m.filter.Value())
	}
}

func TestStoppedScanAndSources(t *testing.T) {
	m := seeded()
	m.Update(batch(engine.SourceEvent{Name: "brute", Active: true, State: engine.SourceStopped, Tried: 11622, Total: 19998},
		engine.DoneEvent{Summary: engine.Summary{Cancelled: true}}))
	out := ansi.Strip(m.View().Content)
	if !strings.Contains(out, "stopped") || strings.Contains(out, "time limit") {
		t.Errorf("header: %s", strings.SplitN(out, "\n", 2)[0])
	}
	key(m, "3")
	if out := ansi.Strip(m.View().Content); !strings.Contains(out, "■ brute") {
		t.Errorf("stopped job not shown as stopped:\n%s", out)
	}
}

func TestChangesTabAndNewFlag(t *testing.T) {
	m := seeded()
	key(m, "6")
	if out := ansi.Strip(m.View().Content); !strings.Contains(out, "No earlier complete scan") {
		t.Error("first scan message missing")
	}
	old := host("api.example.com", resolve.StatusResolved, "9.9.9.9")
	gone := host("legacy.example.com", resolve.StatusResolved, "1.1.1.8")
	base := &store.Baseline{
		Scan:      store.ScanInfo{StartedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), Complete: true, Hosts: 2, Live: 2},
		Hosts:     map[string]store.HostSnap{"api.example.com": store.Snap(&old), "legacy.example.com": store.Snap(&gone)},
		FirstSeen: map[string]time.Time{"api.example.com": time.Now(), "legacy.example.com": time.Now()},
		Seen:      map[string]int{"api.example.com": 3},
	}
	m.SetHistory(base, []store.ScanInfo{base.Scan}, false)
	m.Update(batch(engine.DoneEvent{Summary: engine.Summary{}}))
	out := ansi.Strip(m.View().Content)
	for _, want := range []string{"compared with 2026-12-01", "+ www.example.com", "~ api.example.com", "addresses +1.1.1.1 -9.9.9.9", "- legacy.example.com", "Earlier scans"} {
		if !strings.Contains(out, want) {
			t.Errorf("changes tab missing %q", want)
		}
	}
	if !strings.Contains(m.flagsOf(m.hosts["www.example.com"]), "N") || strings.Contains(m.flagsOf(m.hosts["api.example.com"]), "N") {
		t.Error("N flag should mark only names no earlier scan saw")
	}
	m.Update(tea.WindowSizeMsg{Width: 60, Height: 15})
	for i, l := range strings.Split(m.View().Content, "\n") {
		if w := ansi.StringWidth(l); w > 60 {
			t.Errorf("line %d width %d", i, w)
		}
	}
}

func TestVendorStatusExplained(t *testing.T) {
	m := seeded()
	h := host("lb.example.com", resolve.StatusResolved, "3.3.3.3")
	h.Web = &probe.Result{HTTPS: &probe.Response{URL: "https://lb.example.com/", Status: 200, Proto: "HTTP/2.0"},
		HTTP: &probe.Response{URL: "http://lb.example.com/", Status: 464, Proto: "HTTP/1.1"}}
	m.Update(batch(engine.HostEvent{Host: h, Final: true}, engine.DoneEvent{}))
	m.Update(tea.WindowSizeMsg{Width: 160, Height: 50})
	key(m, "5")
	out := ansi.Strip(m.View().Content)
	if !strings.Contains(out, "Load balancer or proxy rejected the request") || !strings.Contains(out, "lb.example.com") {
		t.Errorf("insights missing 464 issue:\n%s", out)
	}
	key(m, "1")
	for i, n := range m.view {
		if n == "lb.example.com" {
			m.cursor = i
		}
	}
	m.refresh()
	out = ansi.Strip(m.View().Content)
	if !strings.Contains(out, "protocol mismatch") || !strings.Contains(out, "HTTP/2") {
		t.Errorf("detail missing status note or protocol:\n%s", out)
	}
}

func TestArrowKeysSwitchViews(t *testing.T) {
	m := seeded()
	key(m, "right")
	if m.tab != tabDomain {
		t.Fatalf("right from Hosts: tab %d", m.tab)
	}
	key(m, "left")
	key(m, "left")
	if m.tab != tabChanges {
		t.Fatalf("left should wrap from Hosts to Changes: tab %d", m.tab)
	}
	key(m, "right")
	if m.tab != tabHosts {
		t.Fatalf("right should wrap from Changes to Hosts: tab %d", m.tab)
	}

	// While typing a filter the arrows move the cursor, not the view.
	key(m, "/")
	key(m, "w")
	key(m, "left")
	key(m, "right")
	if m.tab != tabHosts || !m.filtering {
		t.Fatalf("arrows changed the view while filtering: tab %d filtering %v", m.tab, m.filtering)
	}
}

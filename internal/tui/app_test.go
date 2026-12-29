package tui

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/report"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/target"
)

type fakeStarter struct {
	started   []string
	settings  []Settings
	cancelled int
}

func (f *fakeStarter) start(d target.Domain, s Settings, id int, m *Model) func() {
	f.started = append(f.started, d.Name)
	f.settings = append(f.settings, s)
	return func() { f.cancelled++ }
}

func defaults() Settings {
	return Settings{
		Sources: []string{"crtsh", "certspotter", "shodan-ct"},
		Enabled: map[string]bool{"crtsh": true, "certspotter": true, "shodan-ct": true},
		Probe:   true,
		MaxTime: 10 * time.Minute,
	}
}

func typeText(a *App, s string) {
	for _, r := range s {
		a.Update(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func press(a *App, code rune) { a.Update(tea.KeyPressMsg{Code: code}) }

func TestStartScreenValidatesAndStarts(t *testing.T) {
	f := &fakeStarter{}
	a := NewApp(AppOptions{Start: f.start, Settings: defaults(), Info: []string{"resolvers    1.1.1.1:53"}})
	a.Init()
	a.Update(tea.WindowSizeMsg{Width: 100, Height: 30})

	view := ansi.Strip(a.View().Content)
	if !strings.Contains(view, "domain ▸") || !strings.Contains(view, "resolvers    1.1.1.1:53") || !strings.Contains(view, "☑ certspotter") {
		t.Fatalf("start screen missing input or settings:\n%s", view)
	}

	typeText(a, "https://bad.example.com")
	press(a, tea.KeyEnter)
	if len(f.started) != 0 || a.err == "" {
		t.Fatalf("invalid input must not start a scan (err %q)", a.err)
	}
	if !strings.Contains(ansi.Strip(a.View().Content), "not a bare domain") {
		t.Error("error not shown on the start screen")
	}

	a.input.SetValue("")
	typeText(a, "Example.COM")
	press(a, tea.KeyEnter)
	if len(f.started) != 1 || f.started[0] != "example.com" || a.scan == nil {
		t.Fatalf("started = %v", f.started)
	}
	if a.scan.width != 100 {
		t.Error("scan view did not inherit the window size")
	}
}

func TestNewScanCancelsAndIgnoresStaleEvents(t *testing.T) {
	f := &fakeStarter{}
	d := target.Domain{Name: "one.com", Registrable: "one.com"}
	a := NewApp(AppOptions{Start: f.start, Initial: &d, Settings: defaults()})
	a.Init()
	if len(f.started) != 1 {
		t.Fatal("initial domain should start immediately")
	}
	first := a.scanID

	typeText(a, "n")
	if a.scan != nil || f.cancelled != 1 {
		t.Fatalf("n should cancel and return to start (cancelled %d)", f.cancelled)
	}
	typeText(a, "two.com")
	press(a, tea.KeyEnter)
	if a.scanID == first || a.scan.domain.Name != "two.com" {
		t.Fatal("second scan not started")
	}

	stale := eventsMsg{scan: first, events: []engine.Event{engine.HostEvent{Host: engine.Host{Name: "x.one.com", Host: resolve.Host{Status: resolve.StatusResolved}}}}}
	a.Update(stale)
	if len(a.scan.names) != 0 {
		t.Fatal("events from the cancelled scan leaked into the new one")
	}
	fresh := eventsMsg{scan: a.scanID, events: []engine.Event{engine.HostEvent{Host: engine.Host{Name: "x.two.com", Host: resolve.Host{Status: resolve.StatusResolved}}}}}
	a.Update(fresh)
	if len(a.scan.names) != 1 {
		t.Fatal("events from the current scan were dropped")
	}
}

func TestNInsideFilterIsText(t *testing.T) {
	f := &fakeStarter{}
	d := target.Domain{Name: "one.com", Registrable: "one.com"}
	a := NewApp(AppOptions{Start: f.start, Initial: &d, Settings: defaults()})
	a.Init()
	typeText(a, "/n")
	if a.scan == nil || a.scan.filter.Value() != "n" {
		t.Fatalf("n typed into the filter should stay text (scan %v)", a.scan != nil)
	}
}

func TestEscOnStartScreenQuits(t *testing.T) {
	a := NewApp(AppOptions{Start: (&fakeStarter{}).start, Settings: defaults()})
	a.Init()
	_, cmd := a.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if cmd == nil {
		t.Fatal("esc should quit from the start screen")
	}
	if _, ok := cmd().(tea.QuitMsg); !ok {
		t.Fatal("esc should return tea.Quit")
	}
}

func keyName(a *App, k string) {
	codes := map[string]rune{"up": tea.KeyUp, "down": tea.KeyDown, "left": tea.KeyLeft, "right": tea.KeyRight,
		"enter": tea.KeyEnter, "esc": tea.KeyEscape, "space": tea.KeySpace, "backspace": tea.KeyBackspace}
	if c, ok := codes[k]; ok {
		msg := tea.KeyPressMsg{Code: c}
		if k == "space" {
			msg.Text = " "
		}
		a.Update(msg)
		return
	}
	typeText(a, k)
}

func TestSettingsEditing(t *testing.T) {
	f := &fakeStarter{}
	a := NewApp(AppOptions{Start: f.start, Settings: defaults()})
	a.Init()
	a.Update(tea.WindowSizeMsg{Width: 100, Height: 40})

	keyName(a, "down") // probing
	keyName(a, "space")
	if a.set.Probe {
		t.Fatal("space should turn probing off")
	}
	if !strings.Contains(ansi.Strip(a.View().Content), "✗ off") {
		t.Error("probing off not shown")
	}
	keyName(a, "space")

	keyName(a, "down") // extra ports
	keyName(a, "enter")
	if a.editing != rowPorts {
		t.Fatal("enter should edit ports")
	}
	typeText(a, "8080,99999")
	keyName(a, "enter")
	if a.editing != rowPorts || !strings.Contains(a.err, "invalid port") {
		t.Fatalf("invalid ports must keep editing with an error (err %q)", a.err)
	}
	for range 6 {
		keyName(a, "backspace")
	}
	typeText(a, " 8443,443")
	keyName(a, "enter")
	if a.editing != 0 || !slices.Equal(a.set.Ports, []int{8080, 8443}) {
		t.Fatalf("ports = %v editing %v err %q", a.set.Ports, a.editing, a.err)
	}

	keyName(a, "down") // time limit
	keyName(a, "right")
	keyName(a, "right")
	if a.set.MaxTime != 30*time.Minute {
		t.Fatalf("time = %s", a.set.MaxTime)
	}
	keyName(a, "left")
	if a.set.MaxTime != 15*time.Minute {
		t.Fatalf("time = %s", a.set.MaxTime)
	}

	for range 5 { // follow refs, active, wordlist, permutations, candidate DNS
		keyName(a, "down")
	}
	keyName(a, "down") // crtsh
	keyName(a, "space")
	keyName(a, "down") // certspotter
	keyName(a, "space")
	keyName(a, "down") // shodan-ct, the last one enabled
	keyName(a, "space")
	if !a.set.Enabled["shodan-ct"] || !strings.Contains(a.err, "at least one source") {
		t.Fatalf("last source must stay enabled (err %q)", a.err)
	}

	keyName(a, "down") // wraps to the domain row
	if a.focus != rowDomain {
		t.Fatalf("focus = %d", a.focus)
	}
	typeText(a, "example.com")
	keyName(a, "enter")
	got := f.settings[0]
	if got.Probe != true || !slices.Equal(got.Ports, []int{8080, 8443}) || got.MaxTime != 15*time.Minute ||
		!slices.Equal(got.EnabledSources(), []string{"shodan-ct"}) {
		t.Fatalf("scan started with %+v", got)
	}
	// The scan gets a copy: later edits must not change a running scan.
	a.set.Enabled["crtsh"] = true
	if f.settings[0].Enabled["crtsh"] {
		t.Error("settings shared with the running scan")
	}
}

func TestEscFromSettingsReturnsToDomain(t *testing.T) {
	a := NewApp(AppOptions{Start: (&fakeStarter{}).start, Settings: defaults()})
	a.Init()
	keyName(a, "down")
	keyName(a, "down")
	_, cmd := a.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if a.focus != rowDomain || cmd != nil && isQuit(cmd) {
		t.Fatal("esc on a settings row should go back to the domain, not quit")
	}
}

func isQuit(cmd tea.Cmd) bool {
	_, ok := cmd().(tea.QuitMsg)
	return ok
}

func TestScanIDAndStartScreenSizes(t *testing.T) {
	f := &fakeStarter{}
	d := target.Domain{Name: "one.com", Registrable: "one.com"}
	a := NewApp(AppOptions{Start: f.start, Initial: &d, Settings: defaults()})
	a.Init()
	if a.ScanID() != 1 {
		t.Fatalf("ScanID = %d", a.ScanID())
	}
	typeText(a, "n")
	if a.ScanID() != 0 {
		t.Fatal("ScanID must be 0 on the start screen so quitting prints no summary")
	}
	for _, sz := range [][2]int{{40, 10}, {80, 24}, {200, 60}} {
		a.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		for i, l := range strings.Split(a.View().Content, "\n") {
			if w := ansi.StringWidth(l); w > sz[0] {
				t.Errorf("%dx%d line %d width %d", sz[0], sz[1], i, w)
			}
		}
	}
}

func TestShortDur(t *testing.T) {
	for d, want := range map[time.Duration]string{time.Minute: "1m", 10 * time.Minute: "10m", time.Hour: "1h", 90 * time.Second: "1m30s", 45 * time.Second: "45s", 90 * time.Minute: "1h30m"} {
		if got := shortDur(d); got != want {
			t.Errorf("shortDur(%s) = %q want %q", d, got, want)
		}
	}
}

func TestActiveNeedsPermission(t *testing.T) {
	f := &fakeStarter{}
	set := defaults()
	set.Active, set.Permute = true, true
	a := NewApp(AppOptions{Start: f.start, Settings: set})
	a.Init()
	a.Update(tea.WindowSizeMsg{Width: 100, Height: 40})
	typeText(a, "example.com")
	keyName(a, "enter")
	if len(f.started) != 0 || a.confirm == nil {
		t.Fatal("active scan must wait for permission")
	}
	if !strings.Contains(ansi.Strip(a.View().Content), "permission required") {
		t.Error("permission prompt not shown")
	}
	keyName(a, "enter") // anything but y cancels
	if len(f.started) != 0 || a.confirm != nil || !strings.Contains(a.err, "cancelled") {
		t.Fatalf("enter must cancel (started %v err %q)", f.started, a.err)
	}
	a.input.SetValue("example.com")
	keyName(a, "enter")
	typeText(a, "y")
	if len(f.started) != 1 || !f.settings[0].Active {
		t.Fatalf("y should start the active scan: %v", f.started)
	}
}

func TestInitialActiveDomainAlsoAsks(t *testing.T) {
	f := &fakeStarter{}
	set := defaults()
	set.Active = true
	d := target.Domain{Name: "one.com", Registrable: "one.com"}
	a := NewApp(AppOptions{Start: f.start, Settings: set, Initial: &d})
	a.Init()
	if len(f.started) != 0 || a.confirm == nil {
		t.Fatal("--active with a domain argument must still ask in the TUI")
	}
}

func TestWordlistRow(t *testing.T) {
	set := defaults()
	set.Active = true
	a := NewApp(AppOptions{Start: (&fakeStarter{}).start, Settings: set, CheckWordlist: func(p string) (string, error) {
		if p == "" {
			return "built-in (19998 words)", nil
		}
		if p == "/missing" {
			return "", errors.New("no such file")
		}
		return p + " (3 words)", nil
	}})
	a.Init()
	a.focus = rowWordlist
	keyName(a, "enter")
	typeText(a, "/missing")
	keyName(a, "enter")
	if a.editing != rowWordlist || !strings.Contains(a.err, "no such file") {
		t.Fatalf("bad path must keep editing (err %q)", a.err)
	}
	for range 8 {
		keyName(a, "backspace")
	}
	typeText(a, "/tmp/w.txt")
	keyName(a, "enter")
	if a.set.Wordlist != "/tmp/w.txt" || a.wordDesc != "/tmp/w.txt (3 words)" {
		t.Fatalf("wordlist %q desc %q", a.set.Wordlist, a.wordDesc)
	}
	keyName(a, "backspace")
	if a.set.Wordlist != "" || !strings.HasPrefix(a.wordDesc, "built-in") {
		t.Fatal("delete should reset to the built-in list")
	}
}

func TestOpenSavedScanFromRecent(t *testing.T) {
	f := &fakeStarter{}
	var opened []string
	doc := report.Document{Domain: "saved.com", StartedAt: time.Date(2026, 12, 29, 9, 51, 0, 0, time.Local), Complete: true,
		Hosts: []engine.Host{host("www.saved.com", resolve.StatusResolved, "192.0.2.1")}}
	doc.FinishedAt = doc.StartedAt.Add(140 * time.Second)
	a := NewApp(AppOptions{Start: f.start, Settings: defaults(),
		Recent: func() []RecentScan {
			return []RecentScan{{Domain: "saved.com", Detail: "2026-12-29 09:51  1 hosts, 1 live, 0 web"}, {Domain: "other.org", Detail: "2026-12-28 10:00  3 hosts"}}
		},
		Open: func(d string, m *Model) error {
			opened = append(opened, d)
			if d == "other.org" {
				return errors.New("gone")
			}
			m.LoadSaved(doc)
			return nil
		}})
	a.Init()
	a.Update(tea.WindowSizeMsg{Width: 110, Height: 40})
	view := ansi.Strip(a.View().Content)
	if !strings.Contains(view, "Recent scans") || !strings.Contains(view, "saved.com  2026-12-29 09:51") {
		t.Fatalf("recent list missing:\n%s", view)
	}

	// Keyboard: up from the domain row wraps to the last Recent entry.
	press(a, tea.KeyUp)
	press(a, tea.KeyEnter)
	if a.scan != nil || !strings.Contains(a.err, "gone") {
		t.Fatalf("failed open should stay on the start screen, err %q", a.err)
	}
	press(a, tea.KeyUp)
	press(a, tea.KeyEnter)
	if a.scan == nil || !a.scan.Saved() || len(f.started) != 0 {
		t.Fatalf("saved scan not opened (opened %v, started %v)", opened, f.started)
	}
	out := ansi.Strip(a.View().Content)
	if !strings.Contains(out, "saved scan from 2026-12-29 09:51, took 2m20s") || !strings.Contains(out, "www.saved.com") {
		t.Errorf("saved view:\n%s", out)
	}

	// r scans the same domain again; n returns to the start screen.
	keyName(a, "r")
	if len(f.started) != 1 || f.started[0] != "saved.com" {
		t.Fatalf("r should rescan, started %v", f.started)
	}
	keyName(a, "n")

	// Mouse: clicking the entry opens it.
	view = a.View().Content
	y := -1
	for i, l := range strings.Split(view, "\n") {
		if strings.Contains(ansi.Strip(l), "saved.com  2026-12-29") {
			y = i
		}
	}
	a.Update(tea.MouseClickMsg{Button: tea.MouseLeft, X: 40, Y: y})
	if a.scan == nil || !a.scan.Saved() {
		t.Fatal("click did not open the saved scan")
	}
	keyName(a, "n")
	// s on a Recent row starts a fresh scan of it.
	press(a, tea.KeyUp)
	press(a, tea.KeyUp)
	keyName(a, "s")
	if len(f.started) != 2 || f.started[1] != "saved.com" {
		t.Errorf("s should scan again, started %v", f.started)
	}
}

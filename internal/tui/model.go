// Package tui is the interactive terminal interface for a scan.
package tui

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/report"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/store"
	"github.com/codevoid048/dnsrex/internal/target"
)

type tab int

const (
	tabHosts tab = iota
	tabDomain
	tabSources
	tabLog
	tabInsights
	tabChanges
)

var tabNames = []string{"Hosts", "Domain", "Sources", "Log", "Insights", "Changes"}

type sortKey int

const (
	sortTree sortKey = iota // labels compared right to left
	sortName                // plain A to Z
	sortStatus
	sortHTTP
	sortIP
	sortSources
	sortProvider
	sortCount
)

var sortNames = []string{"tree", "name", "status", "http", "ip", "sources", "hosting"}

type statusFilter int

const (
	showAll statusFilter = iota
	showLive
	showWeb
	showDead
	showPending
	showFlagged
	filterCount
)

var filterNames = []string{"all", "live", "web", "dead", "pending", "flagged"}

// Model is the Bubble Tea model. It is used through a pointer so Update can
// mutate in place.
type Model struct {
	domain   target.Domain
	cancel   func()
	started  time.Time
	finished time.Time

	width, height int
	st            styles
	tab           tab

	hosts   map[string]*engine.Host
	names   []string
	view    []string
	dirty   bool
	cursor  int
	offset  int
	selName string

	sortBy     sortKey
	sortDesc   bool
	statusF    statusFilter
	showWild   bool
	filter     textinput.Model
	filtering  bool
	techFilter string

	sourceOrder []string
	sources     map[string]engine.SourceEvent
	rdap        *engine.RDAPEvent
	records     *engine.RecordsEvent
	zone        *active.ZoneInfo
	base        *store.Baseline  // last complete scan of this domain, nil if none
	pastScans   []store.ScanInfo // newest first
	historyOff  bool
	saved       bool // showing a stored scan, not a live one
	logs        []engine.LogEvent
	summary     *engine.Summary

	spin      spinner.Model
	detail    viewport.Model
	domainVP  viewport.Model
	logVP     viewport.Model
	insVP     viewport.Model
	chVP      viewport.Model
	insCursor int
	insOffset int
	export    func() ([]string, error)
	zoom      bool
	showHelp  bool
	toast     string
	toastTill time.Time
}

// New builds the model. cancel stops the scan when the user quits.
func New(d target.Domain, cancel func()) *Model {
	ti := textinput.New()
	ti.Prompt = "/ "
	ti.Placeholder = "filter name, ip, title, tech, server, hosting, cname, source"
	ti.CharLimit = 128
	m := &Model{
		domain:   d,
		cancel:   cancel,
		started:  time.Now(),
		hosts:    map[string]*engine.Host{},
		sources:  map[string]engine.SourceEvent{},
		filter:   ti,
		spin:     spinner.New(spinner.WithSpinner(spinner.MiniDot)),
		detail:   viewport.New(),
		domainVP: viewport.New(),
		logVP:    viewport.New(),
		insVP:    viewport.New(),
	}
	m.applyTheme(true)
	return m
}

func (m *Model) applyTheme(dark bool) {
	m.st = newStyles(dark)
	m.spin.Style = m.st.info
}

// Init implements tea.Model.
func (m *Model) Init() tea.Cmd {
	return tea.Batch(m.spin.Tick, tea.RequestBackgroundColor)
}

// SetExporter installs the function behind the e key. It returns the
// paths written.
func (m *Model) SetExporter(f func() ([]string, error)) { m.export = f }

// SetHistory gives the model the previous scan to compare against. base
// may be nil (first scan); off means history is disabled.
func (m *Model) SetHistory(base *store.Baseline, scans []store.ScanInfo, off bool) {
	m.base, m.pastScans, m.historyOff = base, scans, off
}

// LoadSaved shows a stored scan: its events are replayed and the header
// shows when it ran instead of a live timer.
func (m *Model) LoadSaved(doc report.Document) {
	for _, e := range doc.Events() {
		m.apply(e)
	}
	m.saved = true
	m.started = doc.StartedAt
	m.finished = doc.FinishedAt
	if m.finished.IsZero() {
		m.finished = m.started
	}
	m.refresh()
}

// Saved reports whether a stored scan is shown.
func (m *Model) Saved() bool { return m.saved }

// isNew is true for live hosts that no earlier scan has seen.
func (m *Model) isNew(h *engine.Host) bool {
	if m.base == nil || h.Status != resolve.StatusResolved || h.Wildcard != "" {
		return false
	}
	_, seen := m.base.FirstSeen[h.Name]
	return !seen
}

// Typing reports whether keystrokes are going into the filter input, so
// the app does not treat them as commands.
func (m *Model) Typing() bool { return m.filtering }

// Summary returns the final summary once the scan has finished.
func (m *Model) Summary() *engine.Summary { return m.summary }

// Update implements tea.Model.
func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tea.BackgroundColorMsg:
		m.applyTheme(msg.IsDark())
		return m, nil
	case eventsMsg:
		for _, e := range msg.events {
			m.apply(e)
		}
		m.refresh()
		return m, nil
	case spinner.TickMsg:
		if m.summary != nil {
			return m, nil // stop ticking once done
		}
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case tea.MouseWheelMsg:
		return m, m.onWheel(msg)
	case tea.MouseClickMsg:
		m.onClick(msg)
		return m, nil
	case tea.KeyPressMsg:
		return m, m.onKey(msg)
	}
	return m, nil
}

func (m *Model) apply(e engine.Event) {
	switch e := e.(type) {
	case engine.HostEvent:
		h := e.Host
		if _, ok := m.hosts[h.Name]; !ok {
			m.names = append(m.names, h.Name)
		}
		m.hosts[h.Name] = &h
		m.dirty = true
	case engine.SourceEvent:
		if _, ok := m.sources[e.Name]; !ok {
			m.sourceOrder = append(m.sourceOrder, e.Name)
		}
		m.sources[e.Name] = e
	case engine.ZoneEvent:
		m.zone = &e.Info
	case engine.RDAPEvent:
		m.rdap = &e
	case engine.RecordsEvent:
		m.records = &e
	case engine.LogEvent:
		m.logs = append(m.logs, e)
		if len(m.logs) > 5000 {
			m.logs = m.logs[len(m.logs)-5000:]
		}
	case engine.DoneEvent:
		m.summary = &e.Summary
		m.finished = time.Now()
	}
}

// refresh recomputes the visible list if anything changed and keeps the
// selection on the same host.
func (m *Model) refresh() {
	if !m.dirty {
		return
	}
	m.dirty = false
	q := strings.ToLower(strings.TrimSpace(m.filter.Value()))
	view := m.view[:0]
	for _, n := range m.names {
		h := m.hosts[n]
		if !m.showWild && h.Wildcard != "" {
			continue
		}
		if !m.passStatus(h) || (q != "" && !matches(h, q)) || (m.techFilter != "" && !hostHasTech(h, m.techFilter)) {
			continue
		}
		view = append(view, n)
	}
	m.view = view
	m.sortView()
	m.cursor = 0
	if m.selName != "" {
		if i := slices.Index(m.view, m.selName); i >= 0 {
			m.cursor = i
		}
	}
	m.clampCursor()
}

func (m *Model) passStatus(h *engine.Host) bool {
	switch m.statusF {
	case showLive:
		return h.Status == resolve.StatusResolved
	case showWeb:
		return h.Web.Reachable()
	case showDead:
		return h.Status != resolve.StatusResolved && h.Status != resolve.StatusPending
	case showPending:
		return h.Status == resolve.StatusPending
	case showFlagged:
		return m.flagsOf(h) != "" || h.Status == resolve.StatusServFail || h.Status == resolve.StatusTimeout
	}
	return true
}

func matches(h *engine.Host, q string) bool {
	if strings.Contains(h.Name, q) || strings.Contains(strings.ToLower(h.Hosting()), q) {
		return true
	}
	for _, n := range h.Net {
		if strings.Contains(strings.ToLower(n.Org), q) || strings.Contains(strconv.FormatUint(uint64(n.ASN), 10), q) {
			return true
		}
	}
	if h.Web != nil {
		for _, r := range h.Web.All() {
			if strings.Contains(strings.ToLower(r.Title), q) || strings.Contains(strings.ToLower(r.Server), q) {
				return true
			}
			for _, t := range r.Tech {
				if strings.Contains(strings.ToLower(t.Name), q) {
					return true
				}
			}
		}
	}
	for _, ip := range h.IPv4 {
		if strings.Contains(ip.String(), q) {
			return true
		}
	}
	for _, ip := range h.IPv6 {
		if strings.Contains(ip.String(), q) {
			return true
		}
	}
	for _, c := range h.CNAMEs {
		if strings.Contains(c, q) {
			return true
		}
	}
	for _, s := range h.Sources {
		if strings.Contains(s, q) {
			return true
		}
	}
	return false
}

var statusRank = map[resolve.Status]int{
	resolve.StatusResolved: 0, resolve.StatusNoData: 1, resolve.StatusNXDomain: 2,
	resolve.StatusServFail: 3, resolve.StatusRefused: 3, resolve.StatusTimeout: 4,
	resolve.StatusError: 5, resolve.StatusPending: 6,
}

// hierKey orders names by reversed labels so a host sits next to its
// children: example.com, api.example.com, v1.api.example.com, www.example.com.
func hierKey(name string) string {
	labels := strings.Split(name, ".")
	slices.Reverse(labels)
	return strings.Join(labels, "\x00")
}

func (m *Model) sortView() {
	byName := func(a, b string) int { return cmp.Compare(hierKey(a), hierKey(b)) }
	var f func(a, b string) int
	switch m.sortBy {
	case sortName:
		f = func(a, b string) int { return cmp.Compare(a, b) }
	case sortStatus:
		f = func(a, b string) int {
			return cmp.Or(cmp.Compare(statusRank[m.hosts[a].Status], statusRank[m.hosts[b].Status]), byName(a, b))
		}
	case sortHTTP:
		code := func(n string) int {
			if p := m.hosts[n].Web.Primary(); m.hosts[n].Web != nil && p != nil {
				return p.Status
			}
			return 1000 // unprobed and unreachable last
		}
		f = func(a, b string) int { return cmp.Or(cmp.Compare(code(a), code(b)), byName(a, b)) }
	case sortIP:
		f = func(a, b string) int {
			ha, hb := m.hosts[a], m.hosts[b]
			ea, eb := len(ha.IPv4)+len(ha.IPv6) == 0, len(hb.IPv4)+len(hb.IPv6) == 0
			if ea != eb {
				if ea {
					return 1
				}
				return -1
			}
			if !ea {
				if c := firstIP(ha).Compare(firstIP(hb)); c != 0 {
					return c
				}
			}
			return byName(a, b)
		}
	case sortSources:
		f = func(a, b string) int {
			return cmp.Or(cmp.Compare(len(m.hosts[b].Sources), len(m.hosts[a].Sources)), byName(a, b))
		}
	case sortProvider:
		f = func(a, b string) int {
			pa, pb := m.hosts[a].Hosting(), m.hosts[b].Hosting()
			if (pa == "") != (pb == "") {
				if pa == "" {
					return 1
				}
				return -1
			}
			return cmp.Or(cmp.Compare(pa, pb), byName(a, b))
		}
	default:
		f = byName
	}
	if m.sortDesc {
		g := f
		f = func(a, b string) int { return g(b, a) }
	}
	slices.SortStableFunc(m.view, f)
}

func (m *Model) clampCursor() {
	if m.cursor >= len(m.view) {
		m.cursor = len(m.view) - 1
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
	if len(m.view) > 0 {
		m.selName = m.view[m.cursor]
	}
}

func (m *Model) move(delta int) {
	prev := m.selName
	m.cursor += delta
	m.clampCursor()
	if m.selName != prev {
		m.detail.GotoTop()
	}
}

func (m *Model) selected() *engine.Host {
	if m.cursor < 0 || m.cursor >= len(m.view) {
		return nil
	}
	return m.hosts[m.view[m.cursor]]
}

func (m *Model) flash(s string) {
	m.toast = s
	m.toastTill = time.Now().Add(3 * time.Second)
}

func (m *Model) quit() tea.Cmd {
	if m.cancel != nil {
		m.cancel()
	}
	return tea.Quit
}

func (m *Model) onKey(k tea.KeyPressMsg) tea.Cmd {
	key := k.String()
	if key == "ctrl+c" {
		return m.quit()
	}
	if m.filtering {
		switch key {
		case "esc":
			m.filtering = false
			m.filter.SetValue("")
			m.filter.Blur()
			m.dirty = true
			m.refresh()
			return nil
		case "enter", "down", "up":
			m.filtering = false
			m.filter.Blur()
			return nil
		}
		var cmd tea.Cmd
		m.filter, cmd = m.filter.Update(k)
		m.dirty = true
		m.refresh()
		return cmd
	}
	if m.showHelp {
		m.showHelp = false
		return nil
	}

	switch key {
	case "q":
		return m.quit()
	case "?":
		m.showHelp = true
		return nil
	case "tab", "right":
		m.tab = (m.tab + 1) % tab(len(tabNames))
		return nil
	case "shift+tab", "left":
		m.tab = (m.tab + tab(len(tabNames)) - 1) % tab(len(tabNames))
		return nil
	case "1", "2", "3", "4", "5", "6":
		m.tab = tab(key[0] - '1')
		return nil
	case "e":
		if m.export == nil {
			return nil
		}
		paths, err := m.export()
		if err != nil {
			m.flash("export failed: " + err.Error())
		} else {
			m.flash("exported " + strings.Join(paths, ", "))
		}
		return nil
	}

	switch m.tab {
	case tabHosts:
		return m.hostsKey(key)
	case tabDomain:
		scrollKey(&m.domainVP, key)
	case tabLog:
		scrollKey(&m.logVP, key)
	case tabInsights:
		m.insightsKey(key)
	case tabChanges:
		scrollKey(&m.chVP, key)
	}
	return nil
}

func (m *Model) insightsKey(key string) {
	switch key {
	case "j", "down":
		m.insCursor++
	case "k", "up":
		m.insCursor = max(0, m.insCursor-1)
	case "g", "home":
		m.insCursor = 0
	case "G", "end":
		m.insCursor = len(m.techStats()) - 1
	case "J", "shift+down", "ctrl+d", "pgdown":
		m.insVP.ScrollDown(3)
	case "K", "shift+up", "ctrl+u", "pgup":
		m.insVP.ScrollUp(3)
	case "enter":
		techs := m.techStats()
		if m.insCursor < len(techs) {
			m.techFilter = techs[m.insCursor].name
			m.tab = tabHosts
			m.dirty = true
			m.refresh()
			m.flash("showing hosts running " + m.techFilter + " (esc clears)")
		}
	}
}

func (m *Model) hostsKey(key string) tea.Cmd {
	page := max(1, m.listHeight()-1)
	switch key {
	case "j", "down":
		m.move(1)
	case "k", "up":
		m.move(-1)
	case "g", "home":
		m.move(-len(m.view))
	case "G", "end":
		m.move(len(m.view))
	case "ctrl+d", "pgdown", "space":
		m.move(page)
	case "ctrl+u", "pgup":
		m.move(-page)
	case "J", "shift+down":
		m.detail.ScrollDown(1)
	case "K", "shift+up":
		m.detail.ScrollUp(1)
	case "/":
		m.filtering = true
		return m.filter.Focus()
	case "esc":
		if m.zoom {
			m.zoom = false
		} else if m.filter.Value() != "" || m.techFilter != "" {
			m.filter.SetValue("")
			m.techFilter = ""
			m.dirty = true
		}
	case "s":
		m.sortBy = (m.sortBy + 1) % sortCount
		m.dirty = true
		m.flash("sort: " + sortNames[m.sortBy])
	case "S":
		m.sortDesc = !m.sortDesc
		m.dirty = true
		m.flash(map[bool]string{false: "ascending", true: "descending"}[m.sortDesc])
	case "f":
		m.statusF = (m.statusF + 1) % filterCount
		m.dirty = true
		m.flash("show: " + filterNames[m.statusF])
	case "w":
		m.showWild = !m.showWild
		m.dirty = true
		m.flash(map[bool]string{false: "wildcard matches hidden", true: "wildcard matches shown"}[m.showWild])
	case "enter", "z":
		m.zoom = !m.zoom
	case "y":
		if h := m.selected(); h != nil {
			m.flash("copied " + h.Name)
			return tea.SetClipboard(h.Name)
		}
	case "Y":
		if len(m.view) > 0 {
			m.flash("copied " + itoa(len(m.view)) + " names")
			return tea.SetClipboard(strings.Join(m.view, "\n"))
		}
	case "i":
		if h := m.selected(); h != nil && len(h.IPv4)+len(h.IPv6) > 0 {
			var ips []string
			for _, ip := range append(append(h.IPv4[:0:0], h.IPv4...), h.IPv6...) {
				ips = append(ips, ip.String())
			}
			m.flash("copied " + itoa(len(ips)) + " addresses")
			return tea.SetClipboard(strings.Join(ips, "\n"))
		}
	}
	m.refresh()
	return nil
}

func scrollKey(vp *viewport.Model, key string) {
	switch key {
	case "j", "down":
		vp.ScrollDown(1)
	case "k", "up":
		vp.ScrollUp(1)
	case "ctrl+d", "pgdown", "space":
		vp.ScrollDown(max(1, vp.Height()/2))
	case "ctrl+u", "pgup":
		vp.ScrollUp(max(1, vp.Height()/2))
	case "g", "home":
		vp.GotoTop()
	case "G", "end":
		vp.GotoBottom()
	}
}

func (m *Model) onWheel(msg tea.MouseWheelMsg) tea.Cmd {
	delta := 0
	switch msg.Button {
	case tea.MouseWheelUp:
		delta = -3
	case tea.MouseWheelDown:
		delta = 3
	default:
		return nil
	}
	switch m.tab {
	case tabHosts:
		if m.split() && msg.X >= m.listWidth() {
			if delta > 0 {
				m.detail.ScrollDown(delta)
			} else {
				m.detail.ScrollUp(-delta)
			}
		} else {
			m.move(delta)
		}
	case tabDomain:
		wheel(&m.domainVP, delta)
	case tabLog:
		wheel(&m.logVP, delta)
	case tabChanges:
		wheel(&m.chVP, delta)
	case tabInsights:
		if !m.insightsWide() || msg.X >= m.width*38/100 {
			wheel(&m.insVP, delta)
		} else {
			m.insCursor = max(0, m.insCursor+delta)
		}
	}
	return nil
}

func wheel(vp *viewport.Model, d int) {
	if d > 0 {
		vp.ScrollDown(d)
	} else {
		vp.ScrollUp(-d)
	}
}

func (m *Model) onClick(msg tea.MouseClickMsg) {
	if msg.Button != tea.MouseLeft {
		return
	}
	// Tab bar is row 2.
	if msg.Y == tabRow {
		x := 0
		for i, n := range tabNames {
			w := len(n) + 4
			if msg.X >= x && msg.X < x+w {
				m.tab = tab(i)
				return
			}
			x += w
		}
		return
	}
	if m.tab != tabHosts || (m.split() && msg.X >= m.listWidth()) || m.zoom {
		return
	}
	row := msg.Y - bodyTop - listChromeTop
	if row >= 0 && row < m.listHeight() {
		idx := m.offset + row
		if idx < len(m.view) {
			m.move(idx - m.cursor)
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

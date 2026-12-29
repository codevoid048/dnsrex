package tui

import (
	"slices"
	"strings"
	"time"

	bkey "charm.land/bubbles/v2/key"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/codevoid048/dnsrex/internal/probe"
	"github.com/codevoid048/dnsrex/internal/target"
)

// Settings are the per scan choices editable on the start screen. Flags
// provide the initial values; edits last for the session.
type Settings struct {
	Sources []string        // every available source, in display order
	Enabled map[string]bool // sources that will run
	Probe   bool
	Ports   []int // extra ports besides 443 and 80
	MaxTime time.Duration
	Mine    bool // follow names referenced by records, certificates and pages

	// Active discovery. Every scan with Active set asks the user to
	// confirm permission for that domain before anything is sent.
	Active    bool
	Wordlist  string // empty: built-in list
	Permute   bool
	Resolvers string // comma separated servers for candidate checks; empty: the scan's resolvers
}

// EnabledSources lists the enabled sources in display order.
func (s Settings) EnabledSources() []string {
	var out []string
	for _, n := range s.Sources {
		if s.Enabled[n] {
			out = append(out, n)
		}
	}
	return out
}

func (s Settings) clone() Settings {
	c := s
	c.Sources = slices.Clone(s.Sources)
	c.Ports = slices.Clone(s.Ports)
	c.Enabled = make(map[string]bool, len(s.Enabled))
	for k, v := range s.Enabled {
		c.Enabled[k] = v
	}
	return c
}

// timePresets are the values ←/→ step through for the time limit.
var timePresets = []time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute, 10 * time.Minute, 15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 6 * time.Hour}

func stepTime(cur time.Duration, dir int) time.Duration {
	if dir > 0 {
		for _, p := range timePresets {
			if p > cur {
				return p
			}
		}
		return cur
	}
	for i := len(timePresets) - 1; i >= 0; i-- {
		if timePresets[i] < cur {
			return timePresets[i]
		}
	}
	return cur
}

// StartFunc launches a scan of d with settings s. Its events must be sent
// tagged with id (see NewBridge). It may configure m (for example its
// exporter) and returns a function that cancels the scan.
type StartFunc func(d target.Domain, s Settings, id int, m *Model) (cancel func())

// AppOptions configures the application shell.
type AppOptions struct {
	Start    StartFunc
	Initial  *target.Domain // scan immediately instead of asking
	Settings Settings
	Info     []string // read-only lines shown under the settings
	// CheckWordlist validates a wordlist path and describes it, for
	// example "words.txt (9.5M words)". Empty path means built-in.
	CheckWordlist func(path string) (string, error)
	// CheckResolvers validates a comma separated resolver list.
	CheckResolvers func(list string) error
	// History supplies previously scanned domains, most recent first.
	History []string
	// Recent lists saved scans to open from the start screen; called at
	// start and whenever the start screen comes back.
	Recent func() []RecentScan
	// Open loads the newest saved scan of domain into m.
	Open func(domain string, m *Model) error
}

// RecentScan is one entry of the start screen's Recent list.
type RecentScan struct {
	Domain string
	Detail string // e.g. "2026-12-29 09:51  27 hosts, 27 live, 27 web"
}

// maxRecent is how many saved scans the start screen lists.
const maxRecent = 8

// Focusable rows on the start screen, in order. Rows from rowSource on are
// one per source.
const (
	rowDomain = iota
	rowProbe
	rowPorts
	rowTime
	rowMine
	rowActive
	rowWordlist
	rowPermute
	rowResolvers
	rowSource
)

// App is the top level model: a start screen that asks for a domain and
// edits settings, then the scan view. From a scan, n returns here.
type App struct {
	opt      AppOptions
	set      Settings
	input    textinput.Model
	editor   textinput.Model // shared by the ports and wordlist rows
	editing  int             // row being edited, 0 for none
	wordDesc string
	confirm  *target.Domain // waiting for active discovery permission
	focus    int
	err      string
	history  []string
	recent   []RecentScan
	lastView string // last rendered start screen, to map mouse clicks

	scan    *Model
	scanID  int
	initial bool

	width, height int
	dark          bool
	st            styles
}

// NewApp builds the application shell.
func NewApp(opt AppOptions) *App {
	in := textinput.New()
	in.Prompt = "domain ▸ "
	in.Placeholder = "example.com"
	in.CharLimit = 253
	in.ShowSuggestions = true
	// Up and down move between rows; ctrl+n/ctrl+p still cycle history.
	in.KeyMap.NextSuggestion = bkey.NewBinding(bkey.WithKeys("ctrl+n"))
	in.KeyMap.PrevSuggestion = bkey.NewBinding(bkey.WithKeys("ctrl+p"))
	in.SetWidth(48)

	ed := textinput.New()
	ed.Prompt = ""
	ed.CharLimit = 4096
	ed.SetWidth(40)

	set := opt.Settings.clone()
	if set.MaxTime <= 0 {
		set.MaxTime = 10 * time.Minute
	}
	a := &App{opt: opt, set: set, input: in, editor: ed, dark: true, st: newStyles(true), initial: opt.Initial != nil}
	a.wordDesc = a.describeWordlist(set.Wordlist)
	for _, h := range opt.History {
		a.history = append(a.history, h)
	}
	a.input.SetSuggestions(a.history)
	a.loadRecent()
	return a
}

func (a *App) loadRecent() {
	a.recent = nil
	if a.opt.Recent != nil {
		a.recent = a.opt.Recent()
	}
	if len(a.recent) > maxRecent {
		a.recent = a.recent[:maxRecent]
	}
}

func (a *App) recentStart() int { return rowSource + len(a.set.Sources) }

// open shows the newest saved scan of domain.
func (a *App) open(domain string) tea.Cmd {
	d, err := target.ParseInput(domain)
	if err != nil || a.opt.Open == nil {
		a.err = "cannot open " + domain
		return nil
	}
	a.scanID++
	m := New(d, nil)
	m.applyTheme(a.dark)
	if a.width > 0 {
		m.Update(tea.WindowSizeMsg{Width: a.width, Height: a.height})
	}
	if err := a.opt.Open(d.Name, m); err != nil {
		a.err = "cannot open saved scan: " + err.Error()
		return nil
	}
	a.scan, a.err = m, ""
	a.input.Blur()
	return nil
}

func (a *App) describeWordlist(path string) string {
	if a.opt.CheckWordlist == nil {
		if path == "" {
			return "built-in"
		}
		return path
	}
	d, err := a.opt.CheckWordlist(path)
	if err != nil {
		return path + " (" + err.Error() + ")"
	}
	return d
}

// ScanID identifies the scan on screen, or 0 when the start screen is up.
func (a *App) ScanID() int {
	if a.scan == nil {
		return 0
	}
	return a.scanID
}

// Settings returns the current settings.
func (a *App) Settings() Settings { return a.set.clone() }

// Init implements tea.Model.
func (a *App) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.RequestBackgroundColor}
	if a.initial {
		cmds = append(cmds, a.request(*a.opt.Initial))
	} else {
		cmds = append(cmds, a.input.Focus())
	}
	return tea.Batch(cmds...)
}

// request starts a scan, first asking for permission when active
// discovery is on.
func (a *App) request(d target.Domain) tea.Cmd {
	if a.set.Active {
		a.confirm = &d
		a.input.Blur()
		return nil
	}
	return a.start(d)
}

func (a *App) start(d target.Domain) tea.Cmd {
	a.confirm = nil
	a.scanID++
	m := New(d, nil)
	m.applyTheme(a.dark)
	if a.width > 0 {
		m.Update(tea.WindowSizeMsg{Width: a.width, Height: a.height})
	}
	m.cancel = a.opt.Start(d, a.set.clone(), a.scanID, m)
	a.scan = m
	a.err = ""
	a.remember(d.Name)
	a.input.Blur()
	return m.spin.Tick
}

func (a *App) remember(name string) {
	h := []string{name}
	for _, x := range a.history {
		if x != name && len(h) < 20 {
			h = append(h, x)
		}
	}
	a.history = h
	a.input.SetSuggestions(a.history)
}

// backToStart cancels the running scan and shows the start screen.
func (a *App) backToStart() tea.Cmd {
	if a.scan != nil && a.scan.cancel != nil {
		a.scan.cancel()
	}
	a.scan = nil
	a.focus = rowDomain
	a.input.SetValue("")
	a.loadRecent()
	return a.input.Focus()
}

// Update implements tea.Model.
func (a *App) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		a.width, a.height = msg.Width, msg.Height
		a.input.SetWidth(min(60, max(20, msg.Width-24)))
	case tea.BackgroundColorMsg:
		a.dark = msg.IsDark()
		a.st = newStyles(a.dark)
	case eventsMsg:
		if a.scan == nil || msg.scan != a.scanID {
			return a, nil // late events from a cancelled scan
		}
	case tea.MouseClickMsg:
		if a.scan == nil {
			return a, a.startClick(msg)
		}
	case tea.KeyPressMsg:
		if a.scan == nil {
			return a, a.startKey(msg)
		}
		if !a.scan.Typing() && !a.scan.showHelp {
			switch msg.String() {
			case "n":
				return a, a.backToStart()
			case "r":
				if a.scan.Saved() {
					d := a.scan.domain
					a.scan = nil
					a.loadRecent()
					return a, a.request(d)
				}
			}
		}
	}
	if a.scan != nil {
		_, cmd := a.scan.Update(msg)
		return a, cmd
	}
	var cmd tea.Cmd
	if a.editing != 0 {
		a.editor, cmd = a.editor.Update(msg)
	} else {
		a.input, cmd = a.input.Update(msg)
	}
	return a, cmd
}

func (a *App) rows() int { return a.recentStart() + len(a.recent) }

// startClick opens a Recent entry when it is clicked.
func (a *App) startClick(msg tea.MouseClickMsg) tea.Cmd {
	if a.confirm != nil || a.editing != 0 || msg.Button != tea.MouseLeft {
		return nil
	}
	lines := strings.Split(a.lastView, "\n")
	if msg.Y < 0 || msg.Y >= len(lines) {
		return nil
	}
	l := ansi.Strip(lines[msg.Y])
	for i, r := range a.recent {
		if strings.Contains(l, r.Domain+"  "+r.Detail) {
			a.setFocus(a.recentStart() + i)
			return a.open(r.Domain)
		}
	}
	return nil
}

func (a *App) setFocus(f int) tea.Cmd {
	a.focus = (f + a.rows()) % a.rows()
	if a.focus == rowDomain {
		return a.input.Focus()
	}
	a.input.Blur()
	return nil
}

func (a *App) startKey(k tea.KeyPressMsg) tea.Cmd {
	ks := k.String()
	if ks == "ctrl+c" {
		return tea.Quit
	}
	if a.confirm != nil {
		return a.confirmKey(ks)
	}
	if a.editing != 0 {
		return a.editKey(k)
	}
	switch ks {
	case "up", "shift+tab":
		a.err = ""
		return a.setFocus(a.focus - 1)
	case "down":
		a.err = ""
		return a.setFocus(a.focus + 1)
	}
	if a.focus == rowDomain {
		switch ks {
		case "esc":
			return tea.Quit
		case "enter":
			d, err := target.ParseInput(a.input.Value())
			if err != nil {
				a.err = err.Error()
				return nil
			}
			return a.request(d)
		}
		a.err = ""
		var cmd tea.Cmd
		a.input, cmd = a.input.Update(k)
		return cmd
	}

	a.err = ""
	switch ks {
	case "esc":
		return a.setFocus(rowDomain)
	case "k":
		return a.setFocus(a.focus - 1)
	case "j", "tab":
		return a.setFocus(a.focus + 1)
	}
	if i := a.focus - a.recentStart(); i >= 0 && i < len(a.recent) {
		switch ks {
		case "enter", "space", "o":
			return a.open(a.recent[i].Domain)
		case "s":
			d, err := target.ParseInput(a.recent[i].Domain)
			if err != nil {
				a.err = err.Error()
				return nil
			}
			return a.request(d)
		}
		return nil
	}
	toggle := ks == "space" || ks == "enter" || ks == "left" || ks == "right" || ks == "h" || ks == "l"
	switch a.focus {
	case rowProbe:
		if toggle {
			a.set.Probe = !a.set.Probe
		}
	case rowMine:
		if toggle {
			a.set.Mine = !a.set.Mine
		}
	case rowActive:
		if toggle {
			a.set.Active = !a.set.Active
		}
	case rowPermute:
		if toggle {
			a.set.Permute = !a.set.Permute
		}
	case rowPorts:
		switch ks {
		case "enter", "space":
			return a.startEdit(rowPorts, probe.FormatPorts(a.set.Ports), "8080,8443")
		case "backspace", "delete":
			a.set.Ports = nil
		}
	case rowResolvers:
		switch ks {
		case "enter", "space":
			return a.startEdit(rowResolvers, a.set.Resolvers, "1.1.1.1,9.9.9.9")
		case "backspace", "delete":
			a.set.Resolvers = ""
		}
	case rowWordlist:
		switch ks {
		case "enter", "space":
			return a.startEdit(rowWordlist, a.set.Wordlist, "path to a wordlist, empty for built-in")
		case "backspace", "delete":
			a.set.Wordlist, a.wordDesc = "", a.describeWordlist("")
		}
	case rowTime:
		switch ks {
		case "left", "h", "-":
			a.set.MaxTime = stepTime(a.set.MaxTime, -1)
		case "right", "l", "+", "space", "enter":
			a.set.MaxTime = stepTime(a.set.MaxTime, 1)
		}
	default:
		if ks == "space" || ks == "enter" {
			name := a.set.Sources[a.focus-rowSource]
			if a.set.Enabled[name] && len(a.set.EnabledSources()) == 1 {
				a.err = "at least one source must stay enabled"
				return nil
			}
			a.set.Enabled[name] = !a.set.Enabled[name]
		}
	}
	return nil
}

func (a *App) startEdit(row int, value, placeholder string) tea.Cmd {
	a.editing = row
	a.editor.Placeholder = placeholder
	a.editor.SetValue(value)
	a.editor.CursorEnd()
	return a.editor.Focus()
}

func (a *App) editKey(k tea.KeyPressMsg) tea.Cmd {
	switch k.String() {
	case "esc":
		a.editing, a.err = 0, ""
		a.editor.Blur()
		return nil
	case "enter":
		v := strings.TrimSpace(a.editor.Value())
		switch a.editing {
		case rowPorts:
			p, err := probe.ParsePorts(v)
			if err != nil {
				a.err = err.Error()
				return nil
			}
			a.set.Ports = p
		case rowWordlist:
			if v != "" && a.opt.CheckWordlist != nil {
				d, err := a.opt.CheckWordlist(v)
				if err != nil {
					a.err = err.Error()
					return nil
				}
				a.wordDesc = d
			} else {
				a.wordDesc = a.describeWordlist(v)
			}
			a.set.Wordlist = v
		case rowResolvers:
			if v != "" && a.opt.CheckResolvers != nil {
				if err := a.opt.CheckResolvers(v); err != nil {
					a.err = err.Error()
					return nil
				}
			}
			a.set.Resolvers = v
		}
		a.editing, a.err = 0, ""
		a.editor.Blur()
		return nil
	}
	var cmd tea.Cmd
	a.editor, cmd = a.editor.Update(k)
	return cmd
}

// confirmKey handles the permission prompt: only y starts the scan.
func (a *App) confirmKey(ks string) tea.Cmd {
	d := *a.confirm
	if ks == "y" || ks == "Y" {
		return a.start(d)
	}
	a.confirm = nil
	a.err = "active scan of " + d.Name + " cancelled"
	return a.setFocus(rowDomain)
}

// View implements tea.Model.
func (a *App) View() tea.View {
	if a.scan != nil {
		return a.scan.View()
	}
	content := a.startScreen()
	if a.confirm != nil {
		content = a.confirmScreen()
	}
	a.lastView = content
	v := tea.NewView(content)
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	v.WindowTitle = "dnsrex"
	return v
}

func (a *App) place(box string) string {
	if a.width == 0 {
		return box
	}
	// Narrow terminals: clip rather than wrap so the layout never breaks.
	if lipgloss.Width(box) > a.width {
		lines := strings.Split(box, "\n")
		for i, l := range lines {
			lines[i] = ansi.Truncate(l, a.width, "")
		}
		box = strings.Join(lines, "\n")
	}
	return lipgloss.Place(a.width, a.height, lipgloss.Center, lipgloss.Center, box)
}

func (a *App) confirmScreen() string {
	st := a.st
	d := a.confirm.Name
	lines := []string{
		st.warn.Render("Active discovery: permission required"),
		"",
		"This scan will send to " + st.bold.Render(d) + " and its nameservers:",
		"  • tens of thousands of DNS queries (wordlist and permutations)",
		"  • zone transfer (AXFR) requests and DNSSEC zone walking",
		"",
		"Only continue if you own " + st.bold.Render(d) + " or have explicit",
		"permission to test it.",
		"",
		st.key.Render("y") + st.keyDesc.Render(" I own it or have permission, start   ") + st.key.Render("any other key") + st.keyDesc.Render(" cancel"),
	}
	return a.place(st.panelFocus.BorderForeground(st.p.yellow).Padding(1, 3).Render(strings.Join(lines, "\n")))
}

func (a *App) startScreen() string {
	st := a.st
	var b strings.Builder
	line := func(s string) { b.WriteString(s + "\n") }
	cursor := func(row int) string {
		if a.focus == row {
			return st.section.Render("▸ ")
		}
		return "  "
	}

	line(st.badge.Render("dnsrex") + "  " + st.muted.Render("domain and subdomain reconnaissance"))
	line("")
	line(cursor(rowDomain) + a.input.View())
	if a.err != "" {
		line("  " + st.bad.Render("✗ "+a.err))
	} else {
		line("")
	}

	row := func(r int, name, value string) {
		l := st.label.Render(pad(name, 13))
		if a.focus == r {
			l = st.bold.Render(pad(name, 13))
		}
		line(cursor(r) + l + value)
	}
	onOff := func(on bool, offNote string) string {
		if on {
			return st.ok.Render("✓ on")
		}
		return st.muted.Render("✗ off  " + offNote)
	}
	editing := func(r int, v string) string {
		if a.editing == r {
			return a.editor.View()
		}
		return v
	}

	line("")
	line(st.section.Render("Settings"))
	row(rowProbe, "probing", onOff(a.set.Probe, "no HTTP or TLS requests to hosts"))
	ports := "443, 80 only"
	if len(a.set.Ports) > 0 {
		ports = probe.FormatPorts(a.set.Ports) + "  plus 443, 80"
	}
	if !a.set.Probe {
		ports += "  (probing off)"
	}
	row(rowPorts, "extra ports", editing(rowPorts, st.muted.Render(ports)))
	row(rowTime, "time limit", "‹ "+shortDur(a.set.MaxTime)+" ›")
	row(rowMine, "follow refs", onOff(a.set.Mine, "")+st.muted.Render("  names in records, certificates, pages"))

	if a.set.Active {
		row(rowActive, "active", st.warn.Render("✓ on")+st.muted.Render("  asks for permission at start"))
	} else {
		row(rowActive, "active", st.muted.Render("✗ off  passive discovery only"))
	}
	dim := func(s string) string {
		if !a.set.Active {
			return st.muted.Render(ansi.Strip(s))
		}
		return s
	}
	row(rowWordlist, "wordlist", editing(rowWordlist, dim(a.wordDesc)))
	row(rowPermute, "permutations", dim(onOff(a.set.Permute, "")))
	cres := "same as scan resolvers"
	if a.set.Resolvers != "" {
		cres = a.set.Resolvers
	}
	row(rowResolvers, "active DNS", editing(rowResolvers, dim(cres)))

	for i, name := range a.set.Sources {
		title := ""
		if i == 0 {
			title = "sources"
		}
		mark := st.muted.Render("☐ ")
		if a.set.Enabled[name] {
			mark = st.ok.Render("☑ ")
		}
		row(rowSource+i, title, mark+name)
	}
	for _, s := range a.opt.Info {
		line("  " + st.muted.Render(s))
	}

	if len(a.recent) > 0 {
		line("")
		line(st.section.Render("Recent scans") + st.muted.Render("  enter or click opens the saved result, s scans again"))
		for i, r := range a.recent {
			row := a.recentStart() + i
			name := st.muted.Render(r.Domain)
			if a.focus == row {
				name = st.bold.Render(r.Domain)
			}
			line(cursor(row) + name + st.muted.Render("  "+r.Detail))
		}
	}

	line("")
	line(a.startHint())
	b.WriteString(st.muted.Render("Only scan domains you own or are permitted to test."))
	return a.place(st.panelFocus.Padding(1, 3).Render(b.String()))
}

func (a *App) startHint() string {
	st := a.st
	hint := func(pairs ...string) string {
		var parts []string
		for i := 0; i+1 < len(pairs); i += 2 {
			parts = append(parts, st.key.Render(pairs[i])+st.keyDesc.Render(" "+pairs[i+1]))
		}
		return strings.Join(parts, "   ")
	}
	switch {
	case a.editing != 0:
		return hint("enter", "save", "esc", "cancel")
	case a.focus == rowDomain:
		return hint("enter", "scan", "tab", "complete", "↓", "settings", "esc", "quit")
	case a.focus == rowTime:
		return hint("←/→", "change", "↑/↓", "move", "esc", "back")
	case a.focus == rowPorts || a.focus == rowWordlist || a.focus == rowResolvers:
		return hint("enter", "edit", "del", "reset", "↑/↓", "move", "esc", "back")
	default:
		return hint("space", "toggle", "↑/↓", "move", "esc", "back")
	}
}

// shortDur prints whole durations compactly: 45s, 10m, 1h30m.
func shortDur(d time.Duration) string {
	s := d.Round(time.Second).String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

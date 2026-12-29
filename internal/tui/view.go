package tui

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/store"
	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// Screen rows: 0 header, 1 stats, 2 tabs, 3.. body, last row footer.
const (
	tabRow        = 2
	bodyTop       = 3
	listChromeTop = 2 // panel border + column header
	minWidth      = 60
	minHeight     = 12
)

// View implements tea.Model.
func (m *Model) View() tea.View {
	var s string
	if m.width < minWidth || m.height < minHeight {
		s = m.st.warn.Render(fmt.Sprintf("terminal too small (%dx%d), need %dx%d", m.width, m.height, minWidth, minHeight))
	} else {
		body := m.body()
		if m.showHelp {
			body = lipgloss.Place(m.width, m.bodyHeight(), lipgloss.Center, lipgloss.Center, m.helpBox())
		}
		clip := func(l string) string { return ansi.Truncate(l, m.width, "…") }
		s = strings.Join([]string{clip(m.header()), clip(m.stats()), clip(m.tabs()), fit(body, m.width, m.bodyHeight()), clip(m.footer())}, "\n")
	}
	v := tea.NewView(s)
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	v.WindowTitle = "dnsrex " + m.domain.Name
	return v
}

func (m *Model) bodyHeight() int { return max(1, m.height-bodyTop-1) }
func (m *Model) split() bool     { return m.width >= 110 && !m.zoom }
func (m *Model) listWidth() int {
	if m.split() {
		return m.width * 55 / 100
	}
	return m.width
}
func (m *Model) listHeight() int { return max(1, m.bodyHeight()-3) }

// ---------- chrome ----------

func (m *Model) header() string {
	st := m.st
	left := st.badge.Render("dnsrex") + " " + st.title.Render(m.domain.Name)
	if m.domain.Registrable != m.domain.Name {
		left += st.muted.Render("  (" + m.domain.Registrable + ")")
	}
	var state string
	switch {
	case m.saved:
		state = st.info.Render("saved scan") + st.muted.Render(" from "+m.started.Local().Format("2006-01-02 15:04")+", took "+fmtDur(m.finished.Sub(m.started)))
		if m.summary != nil && m.summary.Cancelled {
			state += st.warn.Render("  partial")
		}
	case m.summary != nil && m.summary.Cancelled:
		state = st.warn.Render("stopped") + st.muted.Render(" after "+fmtDur(m.finished.Sub(m.started)))
	case m.summary != nil:
		state = st.ok.Render("done") + st.muted.Render(" in "+fmtDur(m.finished.Sub(m.started)))
	default:
		state = m.spin.View() + st.info.Render(" scanning ") + st.muted.Render(fmtDur(time.Since(m.started)))
	}
	left += "   " + state

	total, done, probeTotal, probed := len(m.names), 0, 0, 0
	for _, h := range m.hosts {
		if h.Status != resolve.StatusPending {
			done++
		}
		switch h.Probe {
		case engine.ProbeQueued:
			probeTotal++
		case engine.ProbeDone:
			probeTotal++
			probed++
		}
	}
	right := st.muted.Render(fmt.Sprintf("resolved %d/%d ", done, total))
	if probeTotal > 0 {
		right += st.muted.Render(fmt.Sprintf("probed %d/%d ", probed, probeTotal))
	}
	if tried, all, running := m.activeProgress(); running {
		right += st.warn.Render("active ") + st.muted.Render(humanCount(tried)+"/"+humanCount(all)+" ")
	}
	right += m.bar(done+probed, total+probeTotal, 16)
	return spread(left, right, m.width)
}

func (m *Model) bar(n, total, w int) string {
	filled := 0
	if total > 0 {
		filled = n * w / total
	}
	return lipgloss.NewStyle().Foreground(m.st.p.accent).Render(strings.Repeat("━", filled)) +
		lipgloss.NewStyle().Foreground(m.st.p.faint).Render(strings.Repeat("━", w-filled))
}

func (m *Model) stats() string {
	st := m.st
	var live, dead, pending, wild, dangling, web, tlsBad, internal int
	for _, h := range m.hosts {
		if h.Web.Reachable() {
			web++
		}
		if h.Web != nil && h.Web.TLS != nil && !h.Web.TLS.Valid {
			tlsBad++
		}
		if len(h.Internal) > 0 {
			internal++
		}
		switch {
		case h.Status == resolve.StatusPending:
			pending++
		case h.Status == resolve.StatusResolved:
			live++
		default:
			dead++
		}
		if h.Wildcard != "" {
			wild++
		}
		if h.Dangling {
			dangling++
		}
	}
	item := func(n int, label string, s lipgloss.Style) string {
		return s.Render(strconv.Itoa(n)) + st.muted.Render(" "+label)
	}
	parts := []string{
		item(len(m.hosts), "hosts", st.bold),
		item(live, "live", st.ok),
	}
	if web > 0 {
		parts = append(parts, item(web, "web", st.info))
	}
	parts = append(parts, item(dead, "dead", st.muted))
	if pending > 0 {
		parts = append(parts, item(pending, "pending", st.info))
	}
	if wild > 0 {
		parts = append(parts, item(wild, "wildcard", st.wild))
	}
	if dangling > 0 {
		parts = append(parts, item(dangling, "dangling", st.bad))
	}
	if tlsBad > 0 {
		parts = append(parts, item(tlsBad, "tls issues", st.bad))
	}
	if internal > 0 {
		parts = append(parts, item(internal, "internal ip", st.warn))
	}
	ok, failed, running, passive := 0, 0, 0, 0
	for _, n := range m.sourceOrder {
		if m.sources[n].Active {
			continue
		}
		passive++
		switch m.sources[n].State {
		case engine.SourceDone:
			ok++
		case engine.SourceFailed:
			failed++
		case engine.SourceStopped:
		default:
			running++
		}
	}
	src := st.muted.Render("sources ") + st.ok.Render(strconv.Itoa(ok)) + st.muted.Render("/"+strconv.Itoa(passive))
	if failed > 0 {
		src += " " + st.bad.Render(strconv.Itoa(failed)+" failed")
	}
	if running > 0 {
		src += " " + st.info.Render(strconv.Itoa(running)+" running")
	}
	if _, _, act := m.activeProgress(); act {
		src += st.muted.Render("  ·  ") + st.warn.Render("active discovery running")
	}
	return " " + strings.Join(parts, st.muted.Render("  ·  ")) + st.muted.Render("  ·  ") + src
}

func (m *Model) tabs() string {
	var out []string
	for i, n := range tabNames {
		label := strconv.Itoa(i+1) + " " + n
		if tab(i) == m.tab {
			out = append(out, m.st.tabActive.Render(label))
		} else {
			out = append(out, m.st.tabInactive.Render(label))
		}
	}
	line := strings.Join(out, "")
	rest := m.width - lipgloss.Width(line)
	if rest > 0 {
		line += lipgloss.NewStyle().Foreground(m.st.p.faint).Render(strings.Repeat("─", rest))
	}
	return line
}

func (m *Model) footer() string {
	st := m.st
	if m.filtering {
		m.filter.SetWidth(max(10, m.width-4))
		return " " + m.filter.View()
	}
	if m.toast != "" && time.Now().Before(m.toastTill) {
		return " " + st.info.Render(m.toast)
	}
	type kh struct{ k, d string }
	var keys []kh
	switch m.tab {
	case tabHosts:
		keys = []kh{{"j/k", "move"}, {"/", "filter"}, {"s/S", "sort"}, {"f", "show:" + filterNames[m.statusF]}, {"w", "wildcards"}, {"enter", "zoom"}, {"y", "copy"}, {"e", "export"}, {"n", "new scan"}, {"←/→", "view"}, {"?", "help"}, {"q", "quit"}}
		if m.saved {
			keys = append([]kh{{"r", "scan again"}}, keys...)
		}
	case tabInsights:
		keys = []kh{{"j/k", "select tech"}, {"enter", "filter hosts"}, {"J/K", "scroll findings"}, {"e", "export"}, {"←/→", "view"}, {"?", "help"}, {"q", "quit"}}
	default:
		keys = []kh{{"j/k", "scroll"}, {"g/G", "top/bottom"}, {"←/→", "view"}, {"1-6", "jump"}, {"e", "export"}, {"n", "new scan"}, {"?", "help"}, {"q", "quit"}}
	}
	var parts []string
	for _, k := range keys {
		parts = append(parts, st.key.Render(k.k)+" "+st.keyDesc.Render(k.d))
	}
	return ansi.Truncate(" "+strings.Join(parts, "  "), m.width, "…")
}

func (m *Model) body() string {
	switch m.tab {
	case tabDomain:
		return m.domainView()
	case tabSources:
		return m.sourcesView()
	case tabLog:
		return m.logView()
	case tabInsights:
		return m.insightsView()
	case tabChanges:
		return m.changesView()
	}
	return m.hostsView()
}

// ---------- domain ----------

func (m *Model) domainView() string {
	w, h := m.width, m.bodyHeight()
	inner := w - 4
	var content string
	if inner >= 110 {
		colW := (inner - 3) / 2
		left := m.registration(colW) + "\n\n" + m.mailSecurity(colW) + "\n\n" + m.wildcards(colW)
		right := m.dnsRecords(colW) + "\n\n" + m.zoneSection(colW)
		content = lipgloss.JoinHorizontal(lipgloss.Top, lipgloss.NewStyle().Width(colW).Render(left), "   ", lipgloss.NewStyle().Width(colW).Render(right))
	} else {
		content = strings.Join([]string{m.registration(inner), m.dnsRecords(inner), m.mailSecurity(inner), m.wildcards(inner), m.zoneSection(inner)}, "\n\n")
	}
	m.domainVP.SetWidth(inner)
	m.domainVP.SetHeight(h - 2)
	m.domainVP.SetContent(content)
	return panel(m.st.panelFocus, " "+m.domain.Name+" ", m.domainVP.View(), w, h, m.st)
}

func (m *Model) registration(w int) string {
	st := m.st
	var b strings.Builder
	b.WriteString(st.section.Render("Registration (RDAP)") + "\n")
	kv := kvWriter(&b, st, w, 13)
	switch {
	case m.rdap == nil:
		b.WriteString(m.spin.View() + st.muted.Render(" querying RDAP for "+m.domain.Registrable) + "\n")
	case m.rdap.Err != "":
		b.WriteString(st.warn.Render(wrapIndent("unavailable: "+m.rdap.Err, w, 0)) + "\n")
	default:
		r := m.rdap.Info
		kv("domain", r.Domain)
		reg := r.Registrar
		if r.RegistrarIANA != "" {
			reg += st.muted.Render(" (IANA " + r.RegistrarIANA + ")")
		}
		kv("registrar", orDash(reg, st))
		if !r.Created.IsZero() {
			kv("created", r.Created.Format("2006-01-02")+st.muted.Render("  "+ago(r.Created)))
		}
		if !r.Expires.IsZero() {
			kv("expires", m.expiry(r.Expires))
		}
		if !r.Updated.IsZero() {
			kv("updated", r.Updated.Format("2006-01-02")+st.muted.Render("  "+ago(r.Updated)))
		}
		if r.DNSSEC {
			kv("DNSSEC", st.ok.Render("signed"))
		} else {
			kv("DNSSEC", st.warn.Render("unsigned"))
		}
		if len(r.Status) > 0 {
			kv("status", strings.Join(r.Status, "\n"))
		}
		if len(r.Nameservers) > 0 {
			kv("nameservers", strings.Join(r.Nameservers, "\n"))
		}
		if r.AbuseEmail != "" {
			kv("abuse", r.AbuseEmail)
		}
		kv("server", st.muted.Render(r.Server))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Model) dnsRecords(w int) string {
	st := m.st
	var b strings.Builder
	b.WriteString(st.section.Render("DNS records") + "\n")
	if m.records == nil {
		b.WriteString(m.spin.View() + st.muted.Render(" querying apex records") + "\n")
		return b.String()
	}
	r := m.records.Records
	kv := kvWriter(&b, st, w, 6)
	none := st.muted.Render("none")
	list := func(label string, vals []string) {
		if len(vals) == 0 {
			kv(label, none)
			return
		}
		kv(label, strings.Join(vals, "\n"))
	}
	list("A", ipStrings(r.A))
	list("AAAA", ipStrings(r.AAAA))
	list("NS", r.NS)
	var mx []string
	sort.Slice(r.MX, func(i, j int) bool { return r.MX[i].Pref < r.MX[j].Pref })
	for _, x := range r.MX {
		mx = append(mx, fmt.Sprintf("%-3d %s", x.Pref, x.Host))
	}
	list("MX", mx)
	if r.SOA != nil {
		kv("SOA", fmt.Sprintf("%s %s\n%s", r.SOA.NS, r.SOA.Mbox, st.muted.Render(fmt.Sprintf("serial %d  refresh %d  retry %d  expire %d  min %d", r.SOA.Serial, r.SOA.Refresh, r.SOA.Retry, r.SOA.Expire, r.SOA.MinTTL))))
	}
	if len(r.CAA) == 0 {
		kv("CAA", st.warn.Render("none, any CA may issue"))
	} else {
		var caa []string
		for _, c := range r.CAA {
			caa = append(caa, fmt.Sprintf("%d %s %q", c.Flag, c.Tag, c.Value))
		}
		kv("CAA", strings.Join(caa, "\n"))
	}
	txt := slices.Clone(r.TXT)
	sort.Strings(txt)
	list("TXT", txt)
	if len(r.Errors) > 0 {
		var keys []string
		for k := range r.Errors {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			kv("err", st.warn.Render(k+": "+r.Errors[k]))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Model) mailSecurity(w int) string {
	st := m.st
	var b strings.Builder
	b.WriteString(st.section.Render("Email security") + "\n")
	if m.records == nil {
		b.WriteString(st.muted.Render("waiting for DNS") + "\n")
		return b.String()
	}
	r := m.records.Records
	kv := kvWriter(&b, st, w, 9)

	spf := ""
	for _, t := range r.TXT {
		if strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			spf = t
		}
	}
	switch {
	case spf == "":
		kv("SPF", st.bad.Render("missing"))
	case strings.Contains(spf, "-all"):
		kv("SPF", st.ok.Render("hard fail (-all)"))
	case strings.Contains(spf, "~all"):
		kv("SPF", st.warn.Render("soft fail (~all)"))
	case strings.Contains(spf, "+all") || strings.Contains(spf, "?all"):
		kv("SPF", st.bad.Render("permissive ("+lastAll(spf)+")"))
	default:
		kv("SPF", st.warn.Render("present, no all mechanism"))
	}

	dmarc := ""
	for _, t := range r.DMARC {
		if strings.HasPrefix(strings.ToLower(t), "v=dmarc1") {
			dmarc = t
		}
	}
	if dmarc == "" {
		kv("DMARC", st.bad.Render("missing"))
	} else {
		p := tagValue(dmarc, "p")
		switch p {
		case "reject":
			kv("DMARC", st.ok.Render("p=reject"))
		case "quarantine":
			kv("DMARC", st.warn.Render("p=quarantine"))
		default:
			kv("DMARC", st.bad.Render("p="+orNone(p)))
		}
		if rua := tagValue(dmarc, "rua"); rua != "" {
			kv("reports", st.muted.Render(rua))
		}
	}
	present := func(label string, v []string) {
		if len(v) > 0 {
			kv(label, st.ok.Render("present"))
		} else {
			kv(label, st.muted.Render("absent"))
		}
	}
	present("MTA-STS", r.MTASTS)
	present("TLS-RPT", r.TLSRPT)
	return strings.TrimRight(b.String(), "\n")
}

func (m *Model) wildcards(w int) string {
	st := m.st
	set := map[string]bool{}
	for _, h := range m.hosts {
		if h.Wildcard != "" {
			set[h.Wildcard] = true
		}
	}
	if m.summary != nil {
		for _, wc := range m.summary.Wildcards {
			set[wc] = true
		}
	}
	var b strings.Builder
	b.WriteString(st.section.Render("DNS wildcards") + "\n")
	if len(set) == 0 {
		if m.summary == nil {
			b.WriteString(st.muted.Render("none detected yet"))
		} else {
			b.WriteString(st.ok.Render("none detected"))
		}
		return b.String()
	}
	var list []string
	for k := range set {
		list = append(list, k)
	}
	sort.Strings(list)
	for _, k := range list {
		b.WriteString(st.wild.Render(ansi.Truncate(k, w, "…")) + "\n")
	}
	b.WriteString(st.muted.Render(wrapIndent("hosts that only match a wildcard are hidden; press w on the Hosts view to show them", w, 0)))
	return b.String()
}

// ---------- sources ----------

func (m *Model) sourcesView() string {
	st := m.st
	w, h := m.width, m.bodyHeight()
	inner := w - 4
	unique := map[string]int{}
	for _, host := range m.hosts {
		if len(host.Sources) == 1 {
			unique[host.Sources[0]]++
		}
	}
	var b strings.Builder
	head := fmt.Sprintf("  %-14s %-9s %7s %7s %8s  %s", "SOURCE", "STATE", "NAMES", "UNIQUE", "TIME", "DETAIL")
	b.WriteString(st.colHead.Render(ansi.Truncate(head, inner, "")) + "\n")
	for _, n := range m.sourceOrder {
		e := m.sources[n]
		if e.Active {
			continue
		}
		var icon, state string
		var s lipgloss.Style
		switch e.State {
		case engine.SourceDone:
			icon, state, s = "✓", "done", st.ok
		case engine.SourceFailed:
			icon, state, s = "✗", "failed", st.bad
		case engine.SourceStopped:
			icon, state, s = "■", "stopped", st.warn
		default:
			icon, state, s = m.spin.View(), "running", st.info
		}
		dur := ""
		if e.Duration > 0 {
			dur = fmtDur(e.Duration)
		}
		detail := ""
		if e.Err != "" {
			detail = st.bad.Render(e.Err)
		} else if e.State == engine.SourceDone && e.Count == 0 {
			detail = st.muted.Render("empty result (not proof that no subdomains exist)")
		}
		line := fmt.Sprintf("%s %-14s %s %7d %7d %8s  ", s.Render(icon), n, s.Render(fmt.Sprintf("%-9s", state)), e.Count, unique[n], dur)
		b.WriteString(ansi.Truncate(line+detail, inner, "…") + "\n")
	}
	b.WriteString(m.activeSection(inner))
	b.WriteString("\n" + st.section.Render("Notes") + "\n")
	notes := []string{
		"NAMES counts distinct in-scope names a source contributed; UNIQUE counts names only that source found.",
		"crt.sh includes expired certificates. Cert Spotter lists unexpired ones only. Set CERTSPOTTER_API_KEY for higher limits.",
		"Responses are cached for an hour in the user cache folder; run with --no-cache to force fresh queries.",
	}
	if m.summary != nil && m.summary.Dropped > 0 {
		notes = append(notes, fmt.Sprintf("%d names were dropped as out of scope or invalid.", m.summary.Dropped))
	}
	for _, n := range notes {
		b.WriteString(st.muted.Render(wrapIndent("• "+n, inner, 2)) + "\n")
	}
	return panel(st.panelFocus, " Sources ", strings.TrimRight(b.String(), "\n"), w, h, st)
}

// ---------- log ----------

func (m *Model) logView() string {
	st := m.st
	w, h := m.width, m.bodyHeight()
	inner := w - 4
	follow := m.logVP.AtBottom() || m.logVP.TotalLineCount() == 0
	var lines []string
	for _, l := range m.logs {
		lvl := st.info.Render("info")
		if l.Level == engine.LevelWarn {
			lvl = st.warn.Render("warn")
		}
		lines = append(lines, st.muted.Render(l.Time.Format("15:04:05"))+" "+lvl+" "+wrapIndent(l.Msg, inner-14, 14))
	}
	if m.saved && len(lines) == 0 {
		lines = append(lines, st.muted.Render("The log is not kept with saved scans. Press r to scan again."))
	}
	if len(lines) == 0 {
		lines = []string{st.muted.Render("no log entries yet")}
	}
	m.logVP.SetWidth(inner)
	m.logVP.SetHeight(h - 2)
	m.logVP.SetContent(strings.Join(lines, "\n"))
	if follow {
		m.logVP.GotoBottom()
	}
	return panel(st.panelFocus, fmt.Sprintf(" Log %d ", len(m.logs)), m.logVP.View(), w, h, st)
}

// ---------- help ----------

func (m *Model) helpBox() string {
	st := m.st
	groups := []struct {
		title string
		keys  [][2]string
	}{
		{"Global", [][2]string{{"→ / tab", "next view"}, {"← / shift+tab", "previous view"}, {"1 … 6", "hosts, domain, sources, log, insights, changes"}, {"e", "export JSON and CSV to the current directory"}, {"n", "new scan (stops this one)"}, {"?", "toggle this help"}, {"q / ctrl+c", "quit (stops the scan)"}}},
		{"Hosts", [][2]string{{"j k / ↑ ↓", "move"}, {"g G", "first / last"}, {"ctrl+d ctrl+u", "page down / up"}, {"/", "filter: name ip title tech server hosting"}, {"esc", "clear filters / leave zoom"}, {"s / S", "cycle sort / reverse"}, {"f", "status: all live web dead pending flagged"}, {"w", "show / hide wildcard matches"}, {"enter / z", "zoom details"}, {"J K", "scroll details"}, {"y Y i", "copy name / all names / addresses"}}},
		{"Insights", [][2]string{{"j k", "select technology"}, {"enter", "show hosts running it"}, {"J K", "scroll findings"}}},
		{"Legend", [][2]string{{"● ◆ ○", "live, wildcard match, pending"}, {"· ◌ ▲ ✖", "nxdomain, no data, error, dangling"}, {"HTTP", "status, … probing, - skipped, × no answer"}, {"N D T I W *", "new since last scan, dangling, TLS issue, internal IP, wildcard, wildcard cert"}}},
	}
	var b strings.Builder
	for i, g := range groups {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(st.section.Render(g.title) + "\n")
		for _, k := range g.keys {
			b.WriteString(st.key.Render(pad(k[0], 16)) + " " + st.keyDesc.Render(k[1]) + "\n")
		}
	}
	b.WriteString("\n" + st.muted.Render("press any key to close"))
	return st.panelFocus.Padding(1, 2).Render(b.String())
}

// ---------- helpers ----------

func panel(style lipgloss.Style, title, content string, w, h int, st styles) string {
	inner := max(1, w-4)
	body := fit(content, inner, max(1, h-2))
	box := style.Width(w).Height(h).Render(body)
	if title == "" {
		return box
	}
	// Overlay the title onto the top border.
	lines := strings.SplitN(box, "\n", 2)
	if len(lines) < 2 {
		return box
	}
	t := st.title.Render(ansi.Truncate(title, max(0, w-6), "…"))
	top := ansi.Truncate(lines[0], 2, "") + t
	rest := ansi.TruncateLeft(lines[0], 2+lipgloss.Width(t), "")
	return top + rest + "\n" + lines[1]
}

// fit clips or pads s to exactly w columns by h rows.
func fit(s string, w, h int) string {
	lines := strings.Split(s, "\n")
	if len(lines) > h {
		lines = lines[:h]
	}
	for i, l := range lines {
		lines[i] = pad(l, w)
	}
	for len(lines) < h {
		lines = append(lines, strings.Repeat(" ", w))
	}
	return strings.Join(lines, "\n")
}

// pad truncates or right-pads s (which may contain ANSI) to w columns.
func pad(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if lipgloss.Width(s) > w {
		return ansi.Truncate(s, w, "…")
	}
	return s + strings.Repeat(" ", w-lipgloss.Width(s))
}

func spread(left, right string, w int) string {
	gap := w - lipgloss.Width(left) - lipgloss.Width(right)
	if gap < 1 {
		return ansi.Truncate(left, w, "…")
	}
	return left + strings.Repeat(" ", gap) + right
}

func section(b *strings.Builder, st styles, name string) {
	b.WriteString("\n" + st.section.Render(name) + "\n")
}

// kvWriter returns a function that writes aligned "label value" rows,
// wrapping long values under the value column.
func kvWriter(b *strings.Builder, st styles, w, labelW int) func(label, value string) {
	return func(label, value string) {
		valW := max(8, w-labelW-1)
		for i, part := range strings.Split(value, "\n") {
			l := ""
			if i == 0 {
				l = label
			}
			wrapped := lipgloss.NewStyle().Width(valW).Render(part)
			for j, wl := range strings.Split(wrapped, "\n") {
				if j > 0 {
					l = ""
				}
				b.WriteString(st.label.Render(pad(l, labelW)) + " " + strings.TrimRight(wl, " ") + "\n")
			}
		}
	}
}

func wrapIndent(s string, w, indent int) string {
	if w <= indent+4 {
		return s
	}
	wrapped := lipgloss.NewStyle().Width(w - indent).Render(s)
	lines := strings.Split(wrapped, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " ")
		if i > 0 {
			lines[i] = strings.Repeat(" ", indent) + lines[i]
		}
	}
	return strings.Join(lines, "\n")
}

func allIPs(h *engine.Host) []netip.Addr {
	return append(append([]netip.Addr(nil), h.IPv4...), h.IPv6...)
}

func firstIP(h *engine.Host) netip.Addr {
	if ips := allIPs(h); len(ips) > 0 {
		return ips[0]
	}
	return netip.Addr{}
}

func ipStrings(ips []netip.Addr) []string {
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

func joinIPs(ips []netip.Addr) string { return strings.Join(ipStrings(ips), "\n") }

func (m *Model) expiry(t time.Time) string {
	d := time.Until(t)
	s := t.Format("2006-01-02") + "  "
	switch {
	case d < 0:
		return s + m.st.bad.Render("expired "+ago(t))
	case d < 30*24*time.Hour:
		return s + m.st.bad.Render("in "+human(d))
	case d < 90*24*time.Hour:
		return s + m.st.warn.Render("in "+human(d))
	}
	return s + m.st.ok.Render("in "+human(d))
}

func ago(t time.Time) string { return human(time.Since(t)) + " ago" }

func human(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	days := int(d.Hours() / 24)
	switch {
	case days >= 365:
		y, rem := days/365, (days%365)/30
		if rem > 0 {
			return fmt.Sprintf("%dy %dmo", y, rem)
		}
		return fmt.Sprintf("%dy", y)
	case days >= 1:
		return fmt.Sprintf("%dd", days)
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

func fmtDur(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
}

// shortIssuer turns "C=US, O=Let's Encrypt, CN=R3" into "Let's Encrypt R3".
func shortIssuer(dn string) string {
	var o, cn string
	for _, part := range strings.Split(dn, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		switch strings.ToUpper(k) {
		case "O":
			o = v
		case "CN":
			cn = v
		}
	}
	switch {
	case o != "" && cn != "" && !strings.Contains(cn, o):
		return o + " " + cn
	case cn != "":
		return cn
	case o != "":
		return o
	}
	return dn
}

func tagValue(record, tag string) string {
	for _, part := range strings.Split(record, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), tag) {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return ""
}

func lastAll(spf string) string {
	for _, f := range strings.Fields(spf) {
		if strings.HasSuffix(f, "all") {
			return f
		}
	}
	return "all"
}

func orDash(s string, st styles) string {
	if s == "" {
		return st.muted.Render("-")
	}
	return s
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// ---------- active discovery ----------

// activeProgress sums candidate progress over running active jobs.
func (m *Model) activeProgress() (tried, total int, running bool) {
	for _, n := range m.sourceOrder {
		e := m.sources[n]
		if e.Active && e.State == engine.SourceRunning {
			running = true
			tried += e.Tried
			total += e.Total
		}
	}
	return tried, total, running
}

func (m *Model) activeSection(inner int) string {
	st := m.st
	var rows []string
	for _, n := range m.sourceOrder {
		e := m.sources[n]
		if !e.Active {
			continue
		}
		var icon string
		var s lipgloss.Style
		switch e.State {
		case engine.SourceDone:
			icon, s = "✓", st.ok
		case engine.SourceFailed:
			icon, s = "✗", st.bad
		case engine.SourceStopped:
			icon, s = "■", st.warn
		default:
			icon, s = m.spin.View(), st.info
		}
		prog := ""
		if e.Total > 0 {
			prog = m.bar(e.Tried, e.Total, 12) + st.muted.Render(fmt.Sprintf(" %s/%s", humanCount(e.Tried), humanCount(e.Total)))
		}
		line := fmt.Sprintf("%s %-12s %s  %s %s  ", s.Render(icon), n, pad(prog, 30),
			st.ok.Render(fmt.Sprintf("%5d", e.Count)), st.muted.Render("found"))
		detail := e.Note
		if e.Err != "" {
			detail = st.bad.Render(e.Err)
		} else {
			detail = st.muted.Render(detail)
		}
		if e.Duration > 0 {
			detail = st.muted.Render(fmtDur(e.Duration)+"  ") + detail
		}
		rows = append(rows, ansi.Truncate(line+detail, inner, "…"))
	}
	if len(rows) == 0 {
		return ""
	}
	head := "\n" + st.section.Render("Active discovery") + st.muted.Render("  candidates are only shown after a second lookup confirms them") + "\n"
	return ansi.Truncate(head, inner+1, "") + strings.Join(rows, "\n") + "\n"
}

func (m *Model) zoneSection(w int) string {
	st := m.st
	var b strings.Builder
	b.WriteString(st.section.Render("Zone (active)") + "\n")
	z := m.zone
	if z == nil {
		b.WriteString(st.muted.Render(wrapIndent("zone transfer and DNSSEC checks run only with active discovery", w, 0)))
		return b.String()
	}
	kv := kvWriter(&b, st, w, 12)
	kv("zone", textsafe.Clean(z.Zone, 253))
	if z.Err != "" {
		kv("error", st.bad.Render(z.Err))
	}
	for _, ns := range z.Nameservers {
		var v string
		switch ns.AXFR {
		case active.AXFRAllowed:
			v = st.bad.Render(fmt.Sprintf("AXFR ALLOWED, %d records", ns.Records))
		case active.AXFRRefused:
			v = st.ok.Render("AXFR refused")
		case active.AXFRBlocked:
			v = st.warn.Render("not contacted (private address)")
		default:
			v = st.muted.Render("AXFR error: " + ns.Detail)
		}
		kv("ns", ns.Name+st.muted.Render(" "+ns.Addr+"  ")+v)
	}
	denial := z.Denial
	switch z.Denial {
	case active.DenialNSEC:
		denial = st.bad.Render("NSEC, zone can be walked") + st.muted.Render(fmt.Sprintf("  %d names, %s", z.Walked, z.WalkNote))
	case active.DenialNSEC3:
		if p := z.NSEC3; p != nil {
			denial = st.warn.Render("NSEC3") + st.muted.Render(fmt.Sprintf("  %d iterations, %d byte salt, opt-out %v; hashes crackable offline", p.Iterations, p.SaltLen, p.OptOut))
		}
	case active.DenialCompact:
		denial = st.ok.Render("compact denial") + st.muted.Render("  online signer, not walkable")
	case active.DenialNone:
		denial = st.muted.Render("unsigned (no DNSSEC)")
	}
	kv("DNSSEC", denial)
	return strings.TrimRight(b.String(), "\n")
}

// humanCount prints counts compactly: 950, 12.3k, 4.5M.
func humanCount(n int) string {
	switch {
	case n >= 1_000_000:
		return strconv.FormatFloat(float64(n)/1e6, 'f', 1, 64) + "M"
	case n >= 10_000:
		return strconv.Itoa(n/1000) + "k"
	case n >= 1000:
		return strconv.FormatFloat(float64(n)/1e3, 'f', 1, 64) + "k"
	}
	return strconv.Itoa(n)
}

// ---------- changes ----------

func (m *Model) changesView() string {
	st := m.st
	w, h := m.width, m.bodyHeight()
	inner := w - 4
	var b strings.Builder
	line := func(s string) { b.WriteString(ansi.Truncate(s, inner, "…") + "\n") }

	switch {
	case m.historyOff:
		line(st.muted.Render("History is off (--no-history): scans are not saved or compared."))
	case m.base == nil && m.saved:
		line(st.muted.Render("No complete scan of " + m.domain.Name + " before this one, so nothing to compare."))
	case m.base == nil:
		line(st.muted.Render("No earlier complete scan of " + m.domain.Name + "."))
		line(st.muted.Render("This scan is saved when it ends and becomes the baseline for the next one."))
	default:
		complete := m.summary != nil && !m.summary.Cancelled
		cur, final := store.SnapAll(m.hosts)
		ch := store.Diff(m.base, cur, final, complete)
		state := st.info.Render("updating while the scan runs")
		if m.summary != nil {
			state = st.ok.Render("final")
			if !complete {
				state = st.warn.Render("partial scan: hosts it never reached are not counted as gone")
			}
		}
		line(st.muted.Render("compared with ") + m.base.Scan.Describe() + "   " + state)
		line(st.bold.Render(ch.Summary()))
		group := func(title string, list []store.Change, sym string, s lipgloss.Style) {
			if len(list) == 0 {
				return
			}
			line("")
			line(st.section.Render(fmt.Sprintf("%s (%d)", title, len(list))))
			for _, c := range list {
				extra := ""
				if hh := m.hosts[c.Name]; hh != nil && c.Kind != "gone" {
					if ips := allIPs(hh); len(ips) > 0 {
						extra += "  " + ips[0].String()
					}
					if hh.Web != nil {
						if p := hh.Web.Primary(); p != nil {
							extra += fmt.Sprintf("  %d", p.Status)
							if p.Title != "" {
								extra += "  " + p.Title
							}
						}
					}
				}
				detail := ""
				if c.Kind != "changed" && len(c.Details) > 0 {
					detail = "  " + strings.Join(c.Details, ", ")
				}
				line(s.Render(sym+" "+c.Name) + st.muted.Render(extra+detail))
				if c.Kind == "changed" {
					for _, d := range c.Details {
						line(st.muted.Render("      " + d))
					}
				}
			}
		}
		group("New", ch.New, "+", st.ok)
		group("Back online", ch.Back, "↑", st.ok)
		group("Gone", ch.Gone, "-", st.bad)
		group("Changed", ch.Changed, "~", st.warn)
	}
	if len(m.pastScans) > 0 {
		line("")
		line(st.section.Render("Earlier scans") + st.muted.Render(fmt.Sprintf("  last %d kept per domain", store.KeepScans)))
		for i, sc := range m.pastScans {
			if i == 20 {
				line(st.muted.Render(fmt.Sprintf("  +%d more", len(m.pastScans)-20)))
				break
			}
			line("  " + sc.Describe())
		}
	}
	m.chVP.SetWidth(inner)
	m.chVP.SetHeight(h - 2)
	m.chVP.SetContent(strings.TrimRight(b.String(), "\n"))
	return panel(st.panelFocus, " Changes since last scan ", m.chVP.View(), w, h, st)
}

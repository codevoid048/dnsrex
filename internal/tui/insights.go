package tui

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/probe"
)

type techStat struct {
	name     string
	versions []string
	cats     []string
	hosts    int
}

// techStats aggregates technologies across hosts, most common first.
func (m *Model) techStats() []techStat {
	by := map[string]*techStat{}
	for _, h := range m.hosts {
		if h.Web == nil {
			continue
		}
		seen := map[string]bool{}
		for _, r := range h.Web.All() {
			for _, t := range r.Tech {
				s := by[t.Name]
				if s == nil {
					s = &techStat{name: t.Name, cats: t.Categories}
					by[t.Name] = s
				}
				if t.Version != "" && !slices.Contains(s.versions, t.Version) {
					s.versions = append(s.versions, t.Version)
				}
				if !seen[t.Name] {
					seen[t.Name] = true
					s.hosts++
				}
			}
		}
	}
	out := make([]techStat, 0, len(by))
	for _, s := range by {
		sort.Strings(s.versions)
		out = append(out, *s)
	}
	slices.SortFunc(out, func(a, b techStat) int {
		return cmp.Or(cmp.Compare(b.hosts, a.hosts), cmp.Compare(a.name, b.name))
	})
	return out
}

func hostHasTech(h *engine.Host, name string) bool {
	if h.Web == nil {
		return false
	}
	for _, r := range h.Web.All() {
		for _, t := range r.Tech {
			if t.Name == name {
				return true
			}
		}
	}
	return false
}

func (m *Model) insightsWide() bool { return m.width >= 100 }

func (m *Model) insightsView() string {
	w, h := m.width, m.bodyHeight()
	techs := m.techStats()
	m.insCursor = max(0, min(m.insCursor, len(techs)-1))
	if m.insightsWide() {
		lw := w * 38 / 100
		return lipgloss.JoinHorizontal(lipgloss.Top, m.techPanel(techs, lw, h), m.findingsPanel(w-lw, h))
	}
	th := max(6, h*2/5)
	return lipgloss.JoinVertical(lipgloss.Left, m.techPanel(techs, w, th), m.findingsPanel(w, h-th))
}

func (m *Model) techPanel(techs []techStat, w, h int) string {
	st := m.st
	inner := w - 4
	rows := max(1, h-3)
	if m.insCursor < m.insOffset {
		m.insOffset = m.insCursor
	}
	if m.insCursor >= m.insOffset+rows {
		m.insOffset = m.insCursor - rows + 1
	}
	lines := []string{st.colHead.Render(ansi.Truncate(fmt.Sprintf("  %5s  %s", "HOSTS", "TECHNOLOGY"), inner, ""))}
	if len(techs) == 0 {
		msg := "no technologies detected yet"
		if m.summary != nil && m.summary.Probed == 0 {
			msg = "nothing probed (probing disabled or no web hosts)"
		}
		lines = append(lines, "", st.muted.Render(msg))
	}
	for i := m.insOffset; i < len(techs) && i < m.insOffset+rows; i++ {
		t := techs[i]
		ver := ""
		if len(t.versions) > 0 {
			ver = " " + strings.Join(t.versions, ", ")
		}
		cat := ""
		if len(t.cats) > 0 {
			cat = "  " + t.cats[0]
		}
		if i == m.insCursor {
			lines = append(lines, st.selected.Render(pad(fmt.Sprintf("▌ %5d  %s%s%s", t.hosts, t.name, ver, cat), inner)))
			continue
		}
		lines = append(lines, ansi.Truncate(fmt.Sprintf("  %5d  ", t.hosts)+t.name+st.info.Render(ver)+st.muted.Render(cat), inner, "…"))
	}
	return panel(st.panelFocus, fmt.Sprintf(" Technologies %d · enter filters hosts ", len(techs)), strings.Join(lines, "\n"), w, h, st)
}

type issue struct {
	sev   lipgloss.Style
	title string
	hosts []string
}

func (m *Model) issues() []issue {
	st := m.st
	var (
		tlsBad   = map[string][]string{}
		expiring []string
		legacy   []string
		httpOnly []string
		noRedir  []string
		noHSTS   []string
		dangling []string
		internal []string
		server5  []string
		proxy    []string
	)
	for _, n := range m.names {
		h := m.hosts[n]
		if h.Dangling {
			dangling = append(dangling, n)
		}
		if len(h.Internal) > 0 {
			internal = append(internal, n+" ("+strings.Join(h.Internal, ", ")+")")
		}
		if h.Web == nil {
			continue
		}
		if t := h.Web.TLS; t != nil {
			switch {
			case !t.Valid:
				tlsBad[t.Problem] = append(tlsBad[t.Problem], n)
			case daysLeft(t) <= 30:
				expiring = append(expiring, fmt.Sprintf("%s (%dd)", n, daysLeft(t)))
			}
			if t.Legacy {
				legacy = append(legacy, n+" ("+t.Version+")")
			}
		}
		https, plain := h.Web.HTTPS, h.Web.HTTP
		httpsOK := https != nil && https.Status > 0
		if plain != nil && plain.Status > 0 && !httpsOK {
			httpOnly = append(httpOnly, n)
		}
		if httpsOK && plain != nil && plain.Status >= 200 && plain.Status < 300 {
			noRedir = append(noRedir, n)
		}
		if httpsOK && https.Status < 400 && https.HSTS == "" {
			noHSTS = append(noHSTS, n)
		}
		for _, r := range h.Web.All() {
			if r.Status >= 500 {
				server5 = append(server5, fmt.Sprintf("%s (%d)", n, r.Status))
				break
			}
		}
		for _, r := range h.Web.All() {
			if note := probe.StatusNote(r.Status); note != "" && r.Status < 500 {
				proxy = append(proxy, fmt.Sprintf("%s %s (%d, %s)", n, schemePort(r.URL), r.Status, note))
			}
		}
	}
	var out []issue
	add := func(sev lipgloss.Style, title string, hosts []string) {
		if len(hosts) > 0 {
			out = append(out, issue{sev, title, hosts})
		}
	}
	add(st.bad, "Dangling CNAME (possible takeover)", dangling)
	if z := m.zone; z != nil {
		var axfr []string
		for _, ns := range z.Nameservers {
			if ns.AXFR == active.AXFRAllowed {
				axfr = append(axfr, fmt.Sprintf("%s %s (%d records)", ns.Name, ns.Addr, ns.Records))
			}
		}
		add(st.bad, "Zone transfer (AXFR) allowed", axfr)
		if z.Walkable {
			add(st.warn, "DNSSEC NSEC lets anyone list the zone", []string{fmt.Sprintf("%s: %d names walked", z.Zone, z.Walked)})
		}
	}
	var problems []string
	for p := range tlsBad {
		problems = append(problems, p)
	}
	sort.Strings(problems)
	for _, p := range problems {
		add(st.bad, "TLS certificate "+p, tlsBad[p])
	}
	add(st.warn, "TLS certificate expires within 30 days", expiring)
	add(st.warn, "Legacy TLS protocol", legacy)
	add(st.warn, "Internal address in public DNS", internal)
	add(st.warn, "HTTP only, no working HTTPS", httpOnly)
	add(st.warn, "Server errors (5xx)", server5)
	add(st.warn, "Load balancer or proxy rejected the request", proxy)
	add(st.info, "Plain HTTP does not redirect to HTTPS", noRedir)
	add(st.info, "HTTPS without HSTS", noHSTS)
	var activeOnly []string
	for _, n := range m.names {
		h := m.hosts[n]
		if len(h.Sources) > 0 && !slices.ContainsFunc(h.Sources, func(s string) bool { return !engine.IsActiveSource(s) }) {
			activeOnly = append(activeOnly, n+" ("+strings.Join(h.Sources, ", ")+")")
		}
	}
	add(st.info, "Found only by active discovery", activeOnly)
	return out
}

func (m *Model) findingsPanel(w, h int) string {
	st := m.st
	inner := w - 4
	var b strings.Builder

	b.WriteString(st.section.Render("Issues") + "\n")
	iss := m.issues()
	if len(iss) == 0 {
		msg := "none found so far"
		if m.summary != nil {
			msg = "none found"
		}
		b.WriteString(st.ok.Render(msg) + "\n")
	}
	for _, is := range iss {
		b.WriteString(is.sev.Render("● "+is.title) + st.muted.Render("  "+strconv.Itoa(len(is.hosts))) + "\n")
		for i, hn := range is.hosts {
			if i == 6 {
				b.WriteString(st.muted.Render(fmt.Sprintf("    +%d more", len(is.hosts)-6)) + "\n")
				break
			}
			b.WriteString(ansi.Truncate("    "+hn, inner, "…") + "\n")
		}
	}

	// Certificates by expiry.
	type certRow struct {
		host string
		days int
	}
	var certs []certRow
	for _, n := range m.names {
		if hh := m.hosts[n]; hh.Web != nil && hh.Web.TLS != nil {
			certs = append(certs, certRow{n, daysLeft(hh.Web.TLS)})
		}
	}
	if len(certs) > 0 {
		slices.SortFunc(certs, func(a, b certRow) int { return cmp.Or(cmp.Compare(a.days, b.days), cmp.Compare(a.host, b.host)) })
		b.WriteString("\n" + st.section.Render("Certificates by expiry") + "\n")
		for i, c := range certs {
			if i == 10 {
				b.WriteString(st.muted.Render(fmt.Sprintf("    +%d more", len(certs)-10)) + "\n")
				break
			}
			ds := fmt.Sprintf("%5dd", c.days)
			s := st.ok
			switch {
			case c.days < 0:
				s = st.bad
			case c.days < 30:
				s = st.bad
			case c.days < 90:
				s = st.warn
			}
			b.WriteString(s.Render(ds) + "  " + ansi.Truncate(c.host, inner-8, "…") + "\n")
		}
	}

	m.breakdown(&b, "Hosting", inner, func(h *engine.Host) string { return h.Hosting() })
	m.breakdown(&b, "HTTP status", inner, func(h *engine.Host) string {
		if h.Web == nil || h.Web.Primary() == nil {
			return ""
		}
		return strconv.Itoa(h.Web.Primary().Status)
	})

	m.insVP.SetWidth(inner)
	m.insVP.SetHeight(h - 2)
	m.insVP.SetContent(strings.TrimRight(b.String(), "\n"))
	title := " Findings "
	if m.insVP.TotalLineCount() > m.insVP.Height() {
		title += fmt.Sprintf("%d%% · J/K scroll ", int(m.insVP.ScrollPercent()*100))
	}
	return panel(st.panel, title, m.insVP.View(), w, h, st)
}

func (m *Model) breakdown(b *strings.Builder, title string, inner int, key func(*engine.Host) string) {
	st := m.st
	counts := map[string]int{}
	for _, h := range m.hosts {
		if k := key(h); k != "" {
			counts[k]++
		}
	}
	if len(counts) == 0 {
		return
	}
	type kc struct {
		k string
		c int
	}
	var list []kc
	for k, c := range counts {
		list = append(list, kc{k, c})
	}
	slices.SortFunc(list, func(a, b kc) int { return cmp.Or(cmp.Compare(b.c, a.c), cmp.Compare(a.k, b.k)) })
	b.WriteString("\n" + st.section.Render(title) + "\n")
	maxC := list[0].c
	for i, e := range list {
		if i == 10 {
			break
		}
		barW := max(1, e.c*12/maxC)
		b.WriteString(ansi.Truncate(fmt.Sprintf("%5d ", e.c)+lipgloss.NewStyle().Foreground(st.p.accent).Render(strings.Repeat("▇", barW))+" "+e.k, inner, "…") + "\n")
	}
}

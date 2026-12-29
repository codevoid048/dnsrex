package tui

import (
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"github.com/codevoid048/dnsrex/internal/asn"
	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/probe"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/target"
)

func (m *Model) hostsView() string {
	h := m.bodyHeight()
	if m.zoom {
		return m.detailPanel(m.width, h, true)
	}
	list := m.listPanel(m.listWidth(), h)
	if !m.split() {
		return list
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, list, m.detailPanel(m.width-m.listWidth(), h, false))
}

// cols holds column widths. Row layout:
// marker(3) name+1 http+1 [addr+1] [title+1] src+1 flags [1+prov]
type cols struct{ name, http, addr, title, src, flags, prov int }

const markerW = 3

func layoutCols(inner int) cols {
	c := cols{http: 4, addr: 18, src: 3, flags: 4, prov: 16}
	fixed := func() int {
		u := markerW + 1 + c.http + 1 + c.src + 1 + c.flags
		if c.addr > 0 {
			u += c.addr + 1
		}
		if c.prov > 0 {
			u += 1 + c.prov
		}
		return u
	}
	if inner-fixed() < 24 {
		c.prov = 0
	}
	if inner-fixed() < 16 {
		c.addr = 0
	}
	rest := max(4, inner-fixed())
	if rest >= 60 { // enough room to show page titles
		c.title = rest * 45 / 100
		rest -= c.title + 1
	}
	c.name = rest
	return c
}

func (m *Model) listPanel(w, h int) string {
	st := m.st
	inner := w - 4
	c := layoutCols(inner)
	lh := m.listHeight()
	if m.cursor < m.offset {
		m.offset = m.cursor
	}
	if m.cursor >= m.offset+lh {
		m.offset = m.cursor - lh + 1
	}
	if m.offset > max(0, len(m.view)-lh) {
		m.offset = max(0, len(m.view)-lh)
	}

	arrow := map[bool]string{false: "▲", true: "▼"}[m.sortDesc]
	label := func(l string, key sortKey) string {
		if m.sortBy == key {
			return l + arrow
		}
		return l
	}
	nameKey := sortTree
	if m.sortBy == sortName {
		nameKey = sortName
	}
	header := "   " + cellPad(label("NAME", nameKey), c.name) + cellPad(label("HTTP", sortHTTP), c.http) +
		cellPad(label("ADDRESS", sortIP), c.addr) + cellPad("TITLE", c.title) +
		cellPad(label("SRC", sortSources), c.src) + pad("FLAG", c.flags) + lastPad(label("HOSTING", sortProvider), c.prov)
	lines := []string{st.colHead.Render(ansi.Truncate(header, inner, ""))}

	if len(m.view) == 0 {
		msg := "no hosts yet"
		if len(m.names) > 0 {
			msg = "no hosts match the current filter (esc clears, f cycles status, w shows wildcards)"
		}
		lines = append(lines, "", st.muted.Render(ansi.Truncate(msg, inner, "…")))
	}
	for i := m.offset; i < len(m.view) && i < m.offset+lh; i++ {
		lines = append(lines, m.row(m.hosts[m.view[i]], c, inner, i == m.cursor))
	}

	title := fmt.Sprintf(" Hosts %d", len(m.view))
	if len(m.view) != len(m.names) {
		title += fmt.Sprintf("/%d", len(m.names))
	}
	title += " · sort " + sortNames[m.sortBy]
	if q := m.filter.Value(); q != "" {
		title += " · /" + q
	}
	if m.techFilter != "" {
		title += " · tech:" + m.techFilter
	}
	if m.statusF != showAll {
		title += " · " + filterNames[m.statusF]
	}
	if m.showWild {
		title += " · +wildcards"
	}
	return panel(st.panelFocus, title+" ", strings.Join(lines, "\n"), w, h, st)
}

func cellPad(s string, w int) string {
	if w <= 0 {
		return ""
	}
	return pad(s, w) + " "
}

func lastPad(s string, w int) string {
	if w <= 0 {
		return ""
	}
	return " " + pad(s, w)
}

// webCell summarises the probe for the HTTP column.
func (m *Model) webCell(h *engine.Host) (string, lipgloss.Style) {
	st := m.st
	switch {
	case h.Probe == engine.ProbeQueued:
		return "…", st.info
	case h.Web == nil:
		return "", st.muted
	case h.Web.Skipped != "":
		return "-", st.muted
	}
	p := h.Web.Primary()
	if p == nil {
		return "×", st.muted
	}
	return strconv.Itoa(p.Status), statusStyle(p.Status, st)
}

func statusStyle(code int, st styles) lipgloss.Style {
	switch {
	case code >= 500:
		return st.bad
	case code >= 400:
		return st.warn
	case code >= 300:
		return st.info
	case code >= 200:
		return st.ok
	}
	return st.muted
}

// titleCell is the page title, the redirect target for redirects, or the
// error when nothing answered.
func titleCell(h *engine.Host) string {
	if h.Web == nil || h.Web.Skipped != "" {
		if h.Web != nil {
			return "not probed: " + h.Web.Skipped
		}
		return ""
	}
	p := h.Web.Primary()
	if p == nil {
		if h.Web.HTTPS != nil && h.Web.HTTPS.Err != "" {
			return h.Web.HTTPS.Err
		}
		return ""
	}
	if p.Title != "" {
		return p.Title
	}
	if p.OffScope != "" {
		return "→ " + p.OffScope
	}
	if p.Status >= 300 && p.Status < 400 && p.FinalURL != "" {
		return "→ " + p.FinalURL
	}
	return ""
}

func (m *Model) flagsOf(h *engine.Host) string {
	f := ""
	if m.isNew(h) {
		f += "N"
	}
	if h.Dangling {
		f += "D"
	}
	if h.Web != nil && h.Web.TLS != nil && !h.Web.TLS.Valid {
		f += "T"
	}
	if len(h.Internal) > 0 {
		f += "I"
	}
	if h.Wildcard != "" {
		f += "W"
	}
	if h.FromWildcardCert {
		f += "*"
	}
	return f
}

func (m *Model) row(h *engine.Host, c cols, inner int, sel bool) string {
	st := m.st
	dot, dotStyle := statusGlyph(h, st)
	addr := ""
	if ips := allIPs(h); len(ips) > 0 {
		addr = ips[0].String()
		if len(ips) > 1 {
			addr += " +" + strconv.Itoa(len(ips)-1)
		}
	} else if h.Status != resolve.StatusResolved && h.Status != resolve.StatusPending {
		addr = string(h.Status)
	}
	web, webStyle := m.webCell(h)
	title := titleCell(h)
	flags := m.flagsOf(h)
	src := strconv.Itoa(len(h.Sources))
	hostingName := h.Hosting()

	if sel {
		line := "▌" + dot + cellPad(h.Name, c.name) + cellPad(web, c.http) + cellPad(addr, c.addr) + cellPad(title, c.title) +
			cellPad(src, c.src) + pad(flags, c.flags) + lastPad(hostingName, c.prov)
		return st.selected.Render(pad(line, inner))
	}
	addrStyle := st.muted
	if h.Status == resolve.StatusResolved {
		addrStyle = lipgloss.NewStyle()
	}
	nameStyle := lipgloss.NewStyle()
	if h.Wildcard != "" {
		nameStyle = st.wild
	} else if h.Status != resolve.StatusResolved && h.Status != resolve.StatusPending {
		nameStyle = st.muted
	}
	flagStyle := st.wild
	if strings.ContainsAny(flags, "DT") {
		flagStyle = st.bad
	} else if strings.Contains(flags, "I") {
		flagStyle = st.warn
	}
	titleStyle := lipgloss.NewStyle()
	if h.Web == nil || h.Web.Primary() == nil || strings.HasPrefix(title, "→") {
		titleStyle = st.muted
	}
	return " " + dotStyle.Render(dot) + nameStyle.Render(cellPad(h.Name, c.name)) + webStyle.Render(cellPad(web, c.http)) +
		addrStyle.Render(cellPad(addr, c.addr)) + titleStyle.Render(cellPad(title, c.title)) +
		st.muted.Render(cellPad(src, c.src)) + flagStyle.Render(pad(flags, c.flags)) + st.info.Render(lastPad(hostingName, c.prov))
}

func statusGlyph(h *engine.Host, st styles) (string, lipgloss.Style) {
	switch h.Status {
	case resolve.StatusResolved:
		if h.Wildcard != "" {
			return "◆ ", st.wild
		}
		return "● ", st.ok
	case resolve.StatusPending:
		return "○ ", st.info
	case resolve.StatusNXDomain:
		if h.Dangling {
			return "✖ ", st.bad
		}
		return "· ", st.muted
	case resolve.StatusNoData:
		return "◌ ", st.muted
	default:
		return "▲ ", st.warn
	}
}

func (m *Model) detailPanel(w, h int, focus bool) string {
	st := m.st
	host := m.selected()
	inner := w - 4
	style := st.panel
	if focus {
		style = st.panelFocus
	}
	if host == nil {
		return panel(style, " Details ", st.muted.Render("select a host"), w, h, st)
	}
	m.detail.SetWidth(inner)
	m.detail.SetHeight(h - 2)
	m.detail.SetContent(m.hostDetail(host, inner))
	title := " " + host.Name + " "
	if m.detail.TotalLineCount() > m.detail.Height() {
		title += fmt.Sprintf("%d%% ", int(m.detail.ScrollPercent()*100))
	}
	return panel(style, title, m.detail.View(), w, h, st)
}

func (m *Model) hostDetail(h *engine.Host, w int) string {
	st := m.st
	var b strings.Builder
	kv := kvWriter(&b, st, w, 12)

	glyph, gs := statusGlyph(h, st)
	status := gs.Render(glyph + string(h.Status))
	if h.Status == resolve.StatusPending {
		status = m.spin.View() + st.info.Render(" resolving")
	}
	b.WriteString(st.title.Render(h.Name) + "\n" + status)
	if h.Wildcard != "" {
		b.WriteString(st.wild.Render("  matches wildcard " + h.Wildcard))
	}
	b.WriteString("\n")
	if h.Dangling {
		b.WriteString(st.bad.Render(wrapIndent("! CNAME points to a name that does not exist (possible takeover)", w, 2)) + "\n")
	}
	if len(h.Internal) > 0 {
		b.WriteString(st.warn.Render(wrapIndent("! internal address in public DNS: "+strings.Join(h.Internal, ", "), w, 2)) + "\n")
	}
	if h.Err != "" {
		b.WriteString(st.warn.Render(h.Err) + "\n")
	}

	section(&b, st, "Addresses")
	ips := allIPs(h)
	if len(ips) == 0 {
		kv("addresses", st.muted.Render("none"))
	}
	netBy := map[string]asn.Info{}
	for _, n := range h.Net {
		netBy[n.IP] = n
	}
	for _, ip := range ips {
		line := ip.String()
		if n, ok := netBy[ip.String()]; ok {
			line += st.muted.Render("  AS"+strconv.FormatUint(uint64(n.ASN), 10)+" ") + st.info.Render(n.Label())
			if n.Country != "" {
				line += st.muted.Render(" · " + n.Country)
			}
		} else if slices.Contains(h.Internal, ip.String()) {
			line += st.warn.Render("  internal")
		}
		b.WriteString(wrapIndent(line, w, 2) + "\n")
	}
	if len(h.Net) > 0 && h.Net[0].Org != "" {
		kv("network", st.muted.Render(h.Net[0].Org))
		if h.Net[0].Prefix != "" {
			kv("prefix", st.muted.Render(h.Net[0].Prefix))
		}
	}
	if len(h.CNAMEs) > 0 {
		section(&b, st, "CNAME chain")
		prev := h.Name
		for _, c := range h.CNAMEs {
			b.WriteString(wrapIndent(st.muted.Render(prev+" → ")+c, w, 2) + "\n")
			prev = c
		}
	}
	if h.Provider != "" {
		kv("hosting", st.info.Render(h.Provider)+st.muted.Render(" (from CNAME)"))
	}

	m.webDetail(&b, h, w)
	m.tlsDetail(&b, h, w)

	section(&b, st, "Discovery")
	kv("sources", strings.Join(h.Sources, ", "))
	if m.base != nil {
		if first, ok := m.base.FirstSeen[h.Name]; ok {
			kv("first seen", first.Local().Format("2006-01-02")+st.muted.Render(fmt.Sprintf("  %s, in %d earlier scans", ago(first), m.base.Seen[h.Name])))
		} else if h.Status == resolve.StatusResolved {
			kv("first seen", st.ok.Render("new in this scan"))
		}
	}
	if h.FromWildcardCert {
		kv("wild cert", st.wild.Render("*."+h.Name)+st.muted.Render(" seen in CT"))
	}
	if h.CertSightings > 0 {
		kv("CT entries", strconv.Itoa(h.CertSightings))
		if !h.CertFirstSeen.IsZero() {
			kv("first cert", h.CertFirstSeen.Format("2006-01-02")+st.muted.Render("  "+ago(h.CertFirstSeen)))
		}
		if !h.CertNotAfter.IsZero() {
			kv("latest exp", m.expiry(h.CertNotAfter))
		}
		if h.CertIssuer != "" {
			kv("issuer", shortIssuer(h.CertIssuer))
		}
	}
	if !h.ResolvedAt.IsZero() {
		kv("resolved", h.ResolvedAt.Format("15:04:05"))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m *Model) webDetail(b *strings.Builder, h *engine.Host, w int) {
	st := m.st
	if h.Status != resolve.StatusResolved {
		return
	}
	section(b, st, "Web")
	switch {
	case h.Probe == engine.ProbeQueued:
		b.WriteString(m.spin.View() + st.info.Render(" probing") + "\n")
		return
	case h.Web == nil:
		b.WriteString(st.muted.Render("probing disabled") + "\n")
		return
	case h.Web.Skipped != "":
		b.WriteString(st.muted.Render("not probed: "+h.Web.Skipped) + "\n")
		return
	}
	kv := kvWriter(b, st, w, 12)
	var techs []probe.Tech
	for _, r := range h.Web.All() {
		label := schemePort(r.URL)
		if r.Status == 0 {
			b.WriteString(st.bold.Render(label) + "  " + st.muted.Render("× "+orNone(r.Err)) + "\n")
			continue
		}
		proto := ""
		if r.Proto != "" {
			proto = "  " + strings.TrimSuffix(r.Proto, ".0")
		}
		b.WriteString(st.bold.Render(label) + "  " + statusStyle(r.Status, st).Render(strconv.Itoa(r.Status)) +
			st.muted.Render("  "+strconv.FormatInt(r.TimeMS, 10)+"ms"+proto) + "\n")
		if note := probe.StatusNote(r.Status); note != "" {
			kv("status", st.warn.Render(note))
		}
		if r.Title != "" {
			kv("title", r.Title)
		}
		for _, hop := range r.Redirects {
			kv("redirect", statusStyle(hop.Status, st).Render(strconv.Itoa(hop.Status))+" "+st.muted.Render(hop.URL))
		}
		if r.FinalURL != "" {
			kv("final", r.FinalURL)
		}
		if r.OffScope != "" {
			kv("leaves", st.warn.Render(r.OffScope)+st.muted.Render(" (out of scope, not followed)"))
		}
		if r.Server != "" {
			kv("server", r.Server)
		}
		if r.PoweredBy != "" {
			kv("powered by", r.PoweredBy)
		}
		if r.ContentType != "" || r.BodyBytes > 0 {
			size := humanBytes(r.BodyBytes)
			if r.Truncated {
				size += "+"
			}
			kv("content", strings.TrimSpace(r.ContentType+"  "+st.muted.Render(size)))
		}
		if strings.HasPrefix(r.URL, "https://") {
			kv("security", check("HSTS", r.HSTS != "", st)+"  "+check("CSP", r.CSP, st)+"  "+check("XFO", r.XFO != "", st))
		}
		for _, t := range r.Tech {
			if !slices.ContainsFunc(techs, func(x probe.Tech) bool { return x.Name == t.Name }) {
				techs = append(techs, t)
			}
		}
	}
	if len(techs) > 0 {
		section(b, st, "Technologies")
		for _, t := range techs {
			line := t.Name
			if t.Version != "" {
				line += " " + st.info.Render(t.Version)
			}
			if len(t.Categories) > 0 {
				line += st.muted.Render("  " + strings.Join(t.Categories, ", "))
			}
			b.WriteString(wrapIndent(line, w, 2) + "\n")
		}
	}
}

func (m *Model) tlsDetail(b *strings.Builder, h *engine.Host, w int) {
	st := m.st
	if h.Web == nil || h.Web.TLS == nil {
		return
	}
	t := h.Web.TLS
	section(b, st, "TLS")
	kv := kvWriter(b, st, w, 12)
	if t.Valid {
		kv("validity", st.ok.Render("✓ valid"))
	} else {
		kv("validity", st.bad.Render("✗ "+t.Problem)+st.muted.Render("  "+t.Detail))
	}
	kv("expires", m.expiry(t.NotAfter))
	kv("issuer", orNone(t.Issuer))
	if t.Subject != "" {
		kv("subject", t.Subject)
	}
	proto := t.Version + st.muted.Render(" · "+t.Cipher)
	if t.ALPN != "" {
		proto += st.muted.Render(" · " + t.ALPN)
	}
	if t.Legacy {
		proto += st.warn.Render("  legacy")
	}
	kv("protocol", proto)
	kv("key", t.Key+st.muted.Render(" · "+t.SigAlg))
	kv("chain", strconv.Itoa(t.ChainLen)+" certificates")
	kv("sha256", st.muted.Render(t.SHA256))
	if len(t.SANs) > 0 {
		var lines []string
		for _, san := range t.SANs {
			name := strings.TrimPrefix(san, "*.")
			switch {
			case !target.InScope(name, m.domain.Name):
				lines = append(lines, st.muted.Render(san))
			case m.hosts[name] == nil:
				lines = append(lines, san+st.wild.Render("  new"))
			default:
				lines = append(lines, san)
			}
		}
		kv("SANs "+strconv.Itoa(len(t.SANs)), strings.Join(lines, "\n"))
	}
}

func check(label string, ok bool, st styles) string {
	if ok {
		return st.ok.Render("✓ " + label)
	}
	return st.muted.Render("✗ " + label)
}

func schemePort(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	s := strings.ToUpper(u.Scheme)
	if p := u.Port(); p != "" {
		s += " :" + p
	}
	return s
}

func humanBytes(n int) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return strconv.Itoa(n) + " B"
}

// daysLeft is used by insights; kept here with the other TLS helpers.
func daysLeft(t *probe.TLSInfo) int { return t.DaysLeft(time.Now()) }

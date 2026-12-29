package tui

import (
	"image/color"

	"charm.land/lipgloss/v2"
)

type palette struct {
	accent, fg, muted, faint, green, red, yellow, blue, magenta, cyan, selBg, barBg color.Color
}

func newPalette(dark bool) palette {
	ld := lipgloss.LightDark(dark)
	return palette{
		accent:  ld(lipgloss.Color("#6B4FD8"), lipgloss.Color("#9D7CFF")),
		fg:      ld(lipgloss.Color("#1F2328"), lipgloss.Color("#E6EDF3")),
		muted:   ld(lipgloss.Color("#59636E"), lipgloss.Color("#8B949E")),
		faint:   ld(lipgloss.Color("#C9D1D9"), lipgloss.Color("#30363D")),
		green:   ld(lipgloss.Color("#1A7F37"), lipgloss.Color("#3FB950")),
		red:     ld(lipgloss.Color("#CF222E"), lipgloss.Color("#F85149")),
		yellow:  ld(lipgloss.Color("#9A6700"), lipgloss.Color("#D29922")),
		blue:    ld(lipgloss.Color("#0969DA"), lipgloss.Color("#58A6FF")),
		magenta: ld(lipgloss.Color("#8250DF"), lipgloss.Color("#D2A8FF")),
		cyan:    ld(lipgloss.Color("#1B7C83"), lipgloss.Color("#56D4DD")),
		selBg:   ld(lipgloss.Color("#DDF4FF"), lipgloss.Color("#1F3A5F")),
		barBg:   ld(lipgloss.Color("#EAEEF2"), lipgloss.Color("#161B22")),
	}
}

type styles struct {
	p                         palette
	badge, title, muted, bold lipgloss.Style
	tabActive, tabInactive    lipgloss.Style
	header, colHead           lipgloss.Style
	selected                  lipgloss.Style
	panel, panelFocus         lipgloss.Style
	section, label            lipgloss.Style
	ok, bad, warn, info, wild lipgloss.Style
	key, keyDesc              lipgloss.Style
	statusBar                 lipgloss.Style
}

func newStyles(dark bool) styles {
	p := newPalette(dark)
	s := lipgloss.NewStyle
	border := lipgloss.RoundedBorder()
	return styles{
		p:           p,
		badge:       s().Bold(true).Foreground(lipgloss.Color("#FFFFFF")).Background(p.accent).Padding(0, 1),
		title:       s().Bold(true).Foreground(p.fg),
		muted:       s().Foreground(p.muted),
		bold:        s().Bold(true),
		tabActive:   s().Bold(true).Foreground(p.accent).Underline(true).Padding(0, 1),
		tabInactive: s().Foreground(p.muted).Padding(0, 1),
		header:      s().Background(p.barBg),
		colHead:     s().Bold(true).Foreground(p.muted),
		selected:    s().Background(p.selBg).Bold(true),
		panel:       s().Border(border).BorderForeground(p.faint).Padding(0, 1),
		panelFocus:  s().Border(border).BorderForeground(p.accent).Padding(0, 1),
		section:     s().Bold(true).Foreground(p.accent),
		label:       s().Foreground(p.muted),
		ok:          s().Foreground(p.green),
		bad:         s().Foreground(p.red),
		warn:        s().Foreground(p.yellow),
		info:        s().Foreground(p.blue),
		wild:        s().Foreground(p.magenta),
		key:         s().Bold(true).Foreground(p.accent),
		keyDesc:     s().Foreground(p.muted),
		statusBar:   s().Foreground(p.muted),
	}
}

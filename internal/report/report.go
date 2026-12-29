// Package report collects scan events into a document and writes it as
// JSON (one versioned document) or CSV (one row per host).
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/rdap"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/target"
	"github.com/codevoid048/dnsrex/internal/textsafe"
)

// SchemaVersion changes whenever a field is removed or changes meaning.
const SchemaVersion = 1

// Document is the full JSON report.
type Document struct {
	SchemaVersion int                    `json:"schema_version"`
	Tool          string                 `json:"tool"`
	ToolVersion   string                 `json:"tool_version"`
	Domain        string                 `json:"domain"`
	Registrable   string                 `json:"registrable_domain"`
	StartedAt     time.Time              `json:"started_at"`
	FinishedAt    time.Time              `json:"finished_at,omitzero"`
	Complete      bool                   `json:"complete"`
	RDAP          *rdap.Info             `json:"rdap,omitempty"`
	RDAPError     string                 `json:"rdap_error,omitempty"`
	Records       *resolve.DomainRecords `json:"records,omitempty"`
	Zone          *active.ZoneInfo       `json:"zone,omitempty"` // active discovery only
	Sources       []engine.SourceEvent   `json:"sources"`
	Hosts         []engine.Host          `json:"hosts"`
	Summary       *engine.Summary        `json:"summary,omitempty"`
}

// Collector accumulates events. It is safe for concurrent use and can be
// snapshotted at any time, so a partial scan can still be exported.
type Collector struct {
	mu      sync.Mutex
	doc     Document
	hosts   map[string]engine.Host
	sources map[string]engine.SourceEvent
	order   []string
	now     func() time.Time
}

// NewCollector starts a document for d.
func NewCollector(d target.Domain, version string) *Collector {
	return &Collector{
		doc: Document{
			SchemaVersion: SchemaVersion, Tool: "dnsrex", ToolVersion: version,
			Domain: d.Name, Registrable: d.Registrable, StartedAt: time.Now().UTC(),
		},
		hosts:   map[string]engine.Host{},
		sources: map[string]engine.SourceEvent{},
		now:     time.Now,
	}
}

// Emit records an event.
func (c *Collector) Emit(e engine.Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch e := e.(type) {
	case engine.HostEvent:
		c.hosts[e.Host.Name] = e.Host
	case engine.SourceEvent:
		if _, ok := c.sources[e.Name]; !ok {
			c.order = append(c.order, e.Name)
		}
		c.sources[e.Name] = e
	case engine.RDAPEvent:
		c.doc.RDAP, c.doc.RDAPError = e.Info, e.Err
	case engine.RecordsEvent:
		r := e.Records
		c.doc.Records = &r
	case engine.ZoneEvent:
		z := e.Info
		c.doc.Zone = &z
	case engine.DoneEvent:
		s := e.Summary
		c.doc.Summary = &s
		c.doc.FinishedAt = c.now().UTC()
		c.doc.Complete = !s.Cancelled
	}
}

// Snapshot returns a copy of the document with hosts sorted by name.
func (c *Collector) Snapshot() Document {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := c.doc
	d.Sources = make([]engine.SourceEvent, 0, len(c.order))
	for _, n := range c.order {
		d.Sources = append(d.Sources, c.sources[n])
	}
	d.Hosts = make([]engine.Host, 0, len(c.hosts))
	for _, h := range c.hosts {
		d.Hosts = append(d.Hosts, h)
	}
	slices.SortFunc(d.Hosts, func(a, b engine.Host) int { return strings.Compare(a.Name, b.Name) })
	return d
}

// WriteJSON writes the document as indented JSON.
func WriteJSON(w io.Writer, d Document) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

// CSVHeader lists the CSV columns in order.
var CSVHeader = []string{
	"name", "status", "ipv4", "ipv6", "cnames", "hosting", "asn", "as_org", "country",
	"wildcard", "dangling_cname", "internal_ips", "sources", "cert_first_seen",
	"https_status", "https_title", "https_final_url", "http_status", "http_final_url",
	"server", "tech", "hsts", "tls_valid", "tls_problem", "tls_issuer", "tls_not_after",
	"tls_days_left", "tls_version", "tls_sans",
}

// WriteCSV writes one row per host. Every cell is sanitised and defused
// against spreadsheet formula injection.
func WriteCSV(w io.Writer, d Document, now time.Time) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(CSVHeader); err != nil {
		return err
	}
	for _, h := range d.Hosts {
		row := csvRow(h, now)
		for i := range row {
			row[i] = textsafe.CSVCell(row[i])
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

func csvRow(h engine.Host, now time.Time) []string {
	ips := func(v []string) string { return strings.Join(v, " ") }
	var v4, v6 []string
	for _, ip := range h.IPv4 {
		v4 = append(v4, ip.String())
	}
	for _, ip := range h.IPv6 {
		v6 = append(v6, ip.String())
	}
	var asnS, org, country string
	if len(h.Net) > 0 {
		n := h.Net[0]
		if n.ASN != 0 {
			asnS = strconv.FormatUint(uint64(n.ASN), 10)
		}
		org, country = n.Org, n.Country
	}
	date := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format("2006-01-02")
	}
	row := []string{
		h.Name, string(h.Status), ips(v4), ips(v6), strings.Join(h.CNAMEs, " "), h.Hosting(), asnS, org, country,
		h.Wildcard, boolStr(h.Dangling), ips(h.Internal), strings.Join(h.Sources, " "), date(h.CertFirstSeen),
	}
	var httpsStatus, httpsTitle, httpsFinal, httpStatus, httpFinal, server, tech, hsts string
	var tlsValid, tlsProblem, tlsIssuer, tlsAfter, tlsDays, tlsVer, sans string
	if w := h.Web; w != nil {
		if r := w.HTTPS; r != nil && r.Status > 0 {
			httpsStatus, httpsTitle, httpsFinal, hsts = strconv.Itoa(r.Status), r.Title, r.FinalURL, r.HSTS
		}
		if r := w.HTTP; r != nil && r.Status > 0 {
			httpStatus, httpFinal = strconv.Itoa(r.Status), r.FinalURL
		}
		if p := w.Primary(); p != nil {
			server = p.Server
			var names []string
			for _, t := range p.Tech {
				n := t.Name
				if t.Version != "" {
					n += " " + t.Version
				}
				names = append(names, n)
			}
			tech = strings.Join(names, "; ")
			if httpsTitle == "" {
				httpsTitle = p.Title
			}
		}
		if t := w.TLS; t != nil {
			tlsValid, tlsProblem, tlsIssuer = boolStr(t.Valid), t.Problem, t.Issuer
			tlsAfter, tlsDays, tlsVer = date(t.NotAfter), strconv.Itoa(t.DaysLeft(now)), t.Version
			sans = strings.Join(t.SANs, " ")
		}
	}
	return append(row, httpsStatus, httpsTitle, httpsFinal, httpStatus, httpFinal, server, tech, hsts,
		tlsValid, tlsProblem, tlsIssuer, tlsAfter, tlsDays, tlsVer, sans)
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// WriteFile writes atomically with 0600 permissions: dnsrex output is
// sensitive and a crash must never leave a half written report.
func WriteFile(path string, write func(io.Writer) error) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".dnsrex-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Export writes JSON and CSV next to each other using base as the path
// prefix and returns the paths written.
func Export(c *Collector, base string) ([]string, error) { return ExportDoc(c.Snapshot(), base) }

// ExportDoc writes a document as base.json and base.csv.
func ExportDoc(d Document, base string) ([]string, error) {
	jp, cp := base+".json", base+".csv"
	if err := WriteFile(jp, func(w io.Writer) error { return WriteJSON(w, d) }); err != nil {
		return nil, fmt.Errorf("write %s: %w", jp, err)
	}
	if err := WriteFile(cp, func(w io.Writer) error { return WriteCSV(w, d, time.Now()) }); err != nil {
		return []string{jp}, fmt.Errorf("write %s: %w", cp, err)
	}
	return []string{jp, cp}, nil
}

// DefaultBase is dnsrex-<domain>-<timestamp> in the current directory.
func DefaultBase(domain string, t time.Time) string {
	return "dnsrex-" + domain + "-" + t.Format("20060102-150405")
}

// Events replays a stored document as the events that produced it, so a
// saved scan can be shown by the same views as a live one.
func (d Document) Events() []engine.Event {
	var out []engine.Event
	if d.RDAP != nil || d.RDAPError != "" {
		out = append(out, engine.RDAPEvent{Info: d.RDAP, Err: d.RDAPError})
	}
	if d.Records != nil {
		out = append(out, engine.RecordsEvent{Records: *d.Records})
	}
	if d.Zone != nil {
		out = append(out, engine.ZoneEvent{Info: *d.Zone})
	}
	for _, src := range d.Sources {
		out = append(out, src)
	}
	for _, h := range d.Hosts {
		out = append(out, engine.HostEvent{Host: h, Final: true})
	}
	sum := engine.Summary{Cancelled: !d.Complete}
	if d.Summary != nil {
		sum = *d.Summary
	}
	out = append(out, engine.DoneEvent{Summary: sum})
	return out
}

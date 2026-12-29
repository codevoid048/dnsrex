package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"

	"github.com/codevoid048/dnsrex/internal/asn"
	"github.com/codevoid048/dnsrex/internal/engine"
	"github.com/codevoid048/dnsrex/internal/probe"
	"github.com/codevoid048/dnsrex/internal/rdap"
	"github.com/codevoid048/dnsrex/internal/resolve"
	"github.com/codevoid048/dnsrex/internal/target"
)

var update = flag.Bool("update", false, "rewrite golden files")

var fixed = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func sample() *Collector {
	c := NewCollector(target.Domain{Name: "example.com", Registrable: "example.com"}, "test")
	c.doc.StartedAt = fixed
	c.now = func() time.Time { return fixed.Add(time.Minute) }
	www := engine.Host{
		Name: "www.example.com", Sources: []string{"crtsh"},
		Host:  resolve.Host{Status: resolve.StatusResolved, IPv4: []netip.Addr{netip.MustParseAddr("192.0.2.10")}},
		Net:   []asn.Info{{IP: "192.0.2.10", ASN: 64500, Org: "EXAMPLE-NET - Example", Country: "GB"}},
		Probe: engine.ProbeDone,
		Web: &probe.Result{
			HTTPS: &probe.Response{URL: "https://www.example.com/", Status: 200, Title: "=HYPERLINK(\"http://evil\")", Server: "nginx",
				Tech: []probe.Tech{{Name: "Nginx", Version: "1.25"}}, HSTS: "max-age=1"},
			HTTP: &probe.Response{URL: "http://www.example.com/", Status: 200, FinalURL: "https://www.example.com/"},
			TLS: &probe.TLSInfo{Valid: false, Problem: probe.TLSExpired, Issuer: "Test CA", Version: "TLS 1.3",
				NotAfter: fixed.Add(-5 * 24 * time.Hour), SANs: []string{"www.example.com"}},
		},
	}
	dead := engine.Host{Name: "old.example.com", Sources: []string{"certspotter"}, Host: resolve.Host{Status: resolve.StatusNXDomain}}
	c.Emit(engine.SourceEvent{Name: "crtsh", State: engine.SourceDone, Count: 1})
	c.Emit(engine.RDAPEvent{Info: &rdap.Info{Domain: "example.com", Registrar: "Reg"}})
	c.Emit(engine.HostEvent{Host: www, Final: true})
	c.Emit(engine.HostEvent{Host: dead, Final: true})
	c.Emit(engine.DoneEvent{Summary: engine.Summary{Hosts: 2}})
	return c
}

func TestJSONGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sample().Snapshot()); err != nil {
		t.Fatal(err)
	}
	golden := filepath.Join("testdata", "report.golden.json")
	if *update {
		os.MkdirAll("testdata", 0o755)
		os.WriteFile(golden, buf.Bytes(), 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/report -update)", err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Fatalf("JSON report changed; if intended run with -update and bump SchemaVersion when fields are removed\n%s", buf.String())
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"schema_version", "tool", "domain", "started_at", "complete", "sources", "hosts", "summary"} {
		if _, ok := m[k]; !ok {
			t.Errorf("required key %q missing", k)
		}
	}
	if m["schema_version"].(float64) != SchemaVersion || m["complete"] != true {
		t.Errorf("schema_version/complete: %v %v", m["schema_version"], m["complete"])
	}
}

func TestCSVRoundTripAndInjection(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, sample().Snapshot(), fixed); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(&buf).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || !slices.Equal(rows[0], CSVHeader) {
		t.Fatalf("rows = %d header = %v", len(rows), rows[0])
	}
	col := func(row []string, name string) string { return row[slices.Index(CSVHeader, name)] }
	www := rows[2] // sorted: old, www
	if col(www, "https_title")[0] != '\'' {
		t.Errorf("formula not defused: %q", col(www, "https_title"))
	}
	if col(www, "tls_days_left") != "-5" || col(www, "tls_problem") != "expired" || col(www, "asn") != "64500" {
		t.Errorf("row = %v", www)
	}
	if col(www, "tech") != "Nginx 1.25" || col(www, "hosting") != "EXAMPLE-NET" {
		t.Errorf("tech/hosting = %q %q", col(www, "tech"), col(www, "hosting"))
	}
	for _, r := range rows {
		if len(r) != len(CSVHeader) {
			t.Fatalf("ragged row %v", r)
		}
	}
}

func TestExportWritesPrivateFiles(t *testing.T) {
	base := filepath.Join(t.TempDir(), "scan")
	paths, err := Export(sample(), base)
	if err != nil || len(paths) != 2 {
		t.Fatal(paths, err)
	}
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", p, st.Mode().Perm())
		}
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(base), ".dnsrex-*"))
	if len(leftovers) != 0 {
		t.Errorf("temp files left: %v", leftovers)
	}
}

func TestEventsReplay(t *testing.T) {
	d := Document{Domain: "example.com", Complete: false,
		Sources: []engine.SourceEvent{{Name: "crtsh", State: engine.SourceDone, Count: 2}},
		Hosts:   []engine.Host{{Name: "a.example.com"}, {Name: "b.example.com"}}}
	c := NewCollector(target.Domain{Name: "example.com", Registrable: "example.com"}, "test")
	for _, e := range d.Events() {
		c.Emit(e)
	}
	got := c.Snapshot()
	if len(got.Hosts) != 2 || len(got.Sources) != 1 || got.Complete || got.Summary == nil || !got.Summary.Cancelled {
		t.Errorf("replay = %+v", got)
	}
}

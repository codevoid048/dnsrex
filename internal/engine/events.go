package engine

import (
	"time"

	"github.com/codevoid048/dnsrex/internal/active"
	"github.com/codevoid048/dnsrex/internal/rdap"
	"github.com/codevoid048/dnsrex/internal/resolve"
)

// Event is anything the engine reports while scanning.
type Event interface{ eventType() string }

// SourceState is the lifecycle of a discovery source.
type SourceState string

const (
	SourceRunning SourceState = "running"
	SourceDone    SourceState = "done"
	SourceFailed  SourceState = "failed"
)

// SourceEvent reports a source starting or finishing. Count is the number
// of distinct in-scope names it contributed.
//
// Active jobs (brute force, permutations, zone checks) also report
// progress: Tried of Total candidates checked, Hits answered before
// confirmation, Count confirmed.
type SourceEvent struct {
	Name     string        `json:"name"`
	Active   bool          `json:"active,omitempty"`
	State    SourceState   `json:"state"`
	Count    int           `json:"count"`
	Tried    int           `json:"tried,omitempty"`
	Total    int           `json:"total,omitempty"`
	Hits     int           `json:"hits,omitempty"`
	Note     string        `json:"note,omitempty"`
	Err      string        `json:"error,omitempty"`
	Duration time.Duration `json:"duration_ns,omitempty"`
}

// ZoneEvent carries zone transfer and DNSSEC results (active discovery).
type ZoneEvent struct {
	Info active.ZoneInfo `json:"zone"`
}

// RDAPEvent carries registration data.
type RDAPEvent struct {
	Info     *rdap.Info    `json:"info,omitempty"`
	Err      string        `json:"error,omitempty"`
	Duration time.Duration `json:"duration_ns"`
}

// RecordsEvent carries the apex DNS records.
type RecordsEvent struct {
	Records  resolve.DomainRecords `json:"records"`
	Duration time.Duration         `json:"duration_ns"`
}

// HostEvent carries a full snapshot of a host after any change. Final is
// set once resolution has finished for that host.
type HostEvent struct {
	Host  Host `json:"host"`
	Final bool `json:"final"`
}

// Level is a log severity.
type Level string

const (
	LevelInfo Level = "info"
	LevelWarn Level = "warn"
)

// LogEvent is a human readable progress note.
type LogEvent struct {
	Time  time.Time `json:"time"`
	Level Level     `json:"level"`
	Msg   string    `json:"msg"`
}

// Summary totals a finished scan.
type Summary struct {
	Hosts         int                    `json:"hosts"`
	ByStatus      map[resolve.Status]int `json:"by_status"`
	WildcardHosts int                    `json:"wildcard_hosts"`
	Wildcards     []string               `json:"wildcards,omitempty"`
	Dropped       int                    `json:"dropped_out_of_scope_or_invalid"`
	Probed        int                    `json:"probed"`
	Web           int                    `json:"web"`
	TLSIssues     int                    `json:"tls_issues"`
	SourcesOK     []string               `json:"sources_ok"`
	SourcesFailed []string               `json:"sources_failed,omitempty"`
	Duration      time.Duration          `json:"duration_ns"`
	Cancelled     bool                   `json:"cancelled,omitempty"`
	TimedOut      bool                   `json:"timed_out,omitempty"` // stopped by the scan time limit

	ActiveTried    int `json:"active_tried,omitempty"`    // candidate names checked
	ActiveOnly     int `json:"active_only,omitempty"`     // hosts found only by active discovery
	ActiveRejected int `json:"active_rejected,omitempty"` // candidate hits that failed confirmation
}

// DoneEvent is the last event of a scan.
type DoneEvent struct {
	Summary Summary `json:"summary"`
}

func (SourceEvent) eventType() string  { return "source" }
func (RDAPEvent) eventType() string    { return "rdap" }
func (RecordsEvent) eventType() string { return "records" }
func (HostEvent) eventType() string    { return "host" }
func (LogEvent) eventType() string     { return "log" }
func (DoneEvent) eventType() string    { return "done" }
func (ZoneEvent) eventType() string    { return "zone" }

// Type returns the event's wire name for NDJSON output.
func Type(e Event) string { return e.eventType() }

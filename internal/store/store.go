// Package store keeps scan history in a local SQLite database so each scan
// can be compared with the last one: new hosts, hosts that went dead, and
// changes to addresses, HTTP, certificates and technologies.
//
// The database lives at DefaultPath, in a 0700 directory with 0600
// permissions (on Windows the folder's normal access rules apply). Every query is parameterised; stored strings were already
// sanitised by the engine and are treated as untrusted when displayed.
package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure Go driver, keeps the binary cgo free

	"github.com/codevoid048/dnsrex/internal/report"
)

// KeepScans is how many scans per domain are retained.
const KeepScans = 100

const schemaVersion = 1

var schema = []string{
	`CREATE TABLE scans (
		id           INTEGER PRIMARY KEY,
		domain       TEXT    NOT NULL,
		started_at   INTEGER NOT NULL, -- unix seconds
		finished_at  INTEGER NOT NULL,
		complete     INTEGER NOT NULL,
		active       INTEGER NOT NULL,
		tool_version TEXT    NOT NULL,
		hosts        INTEGER NOT NULL,
		live         INTEGER NOT NULL,
		web          INTEGER NOT NULL,
		report_gz    BLOB    NOT NULL  -- full JSON report, gzip
	)`,
	`CREATE INDEX scans_domain ON scans(domain, started_at)`,
	`CREATE TABLE hosts (
		scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
		name    TEXT    NOT NULL,
		snap    TEXT    NOT NULL, -- JSON HostSnap
		PRIMARY KEY (scan_id, name)
	) WITHOUT ROWID`,
	`CREATE INDEX hosts_name ON hosts(name)`,
}

// Store is a handle on the history database. It is safe for concurrent
// use.
type Store struct {
	db *sql.DB
}

// DefaultPath is $XDG_DATA_HOME/dnsrex/history.db when XDG_DATA_HOME is
// set, otherwise %LocalAppData%\dnsrex\history.db on Windows and
// ~/.local/share/dnsrex/history.db elsewhere.
func DefaultPath() (string, error) {
	base := os.Getenv("XDG_DATA_HOME")
	if (base == "" || !filepath.IsAbs(base)) && runtime.GOOS == "windows" {
		base = os.Getenv("LocalAppData")
	}
	if base == "" || !filepath.IsAbs(base) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "share")
	}
	return filepath.Join(base, "dnsrex", "history.db"), nil
}

// Open opens or creates the database and applies migrations.
func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// Create the file with private permissions before SQLite does.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	_ = os.Chmod(path, 0o600)

	dsn := "file:" + path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; scans are saved rarely
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("history database %s: %w", path, err)
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return err
	}
	switch {
	case v == schemaVersion:
		return nil
	case v > schemaVersion:
		return fmt.Errorf("created by a newer dnsrex (schema %d, this build knows %d)", v, schemaVersion)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range schema {
		if _, err := tx.Exec(q); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, schemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

// ScanInfo summarises one stored scan.
type ScanInfo struct {
	ID         int64
	Domain     string
	StartedAt  time.Time
	FinishedAt time.Time // zero while running, or if the scan never finished
	Complete   bool
	Active     bool
	Hosts      int
	Live       int
	Web        int
}

// Begin records a scan that has just started and returns its id. The
// scan is saved again with Update while it runs, so a crash or kill keeps
// everything up to the last update. Old scans of the domain are pruned.
func (s *Store) Begin(ctx context.Context, doc report.Document, activeRan bool) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, `INSERT INTO scans (domain, started_at, finished_at, complete, active, tool_version, hosts, live, web, report_gz)
		VALUES (?, ?, 0, 0, ?, ?, 0, 0, 0, x'')`, doc.Domain, doc.StartedAt.Unix(), activeRan, doc.ToolVersion)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE domain = ? AND id NOT IN
		(SELECT id FROM scans WHERE domain = ? ORDER BY started_at DESC, id DESC LIMIT ?)`, doc.Domain, doc.Domain, KeepScans); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return id, s.Update(ctx, id, doc, false)
}

// Update replaces the stored state of scan id with doc. final marks the
// scan as ended: only then is its finish time set, and only a final,
// complete scan can become the baseline for later scans.
func (s *Store) Update(ctx context.Context, id int64, doc report.Document, final bool) error {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if err := json.NewEncoder(zw).Encode(doc); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	live, web := 0, 0
	snaps := make([]HostSnap, 0, len(doc.Hosts))
	for i := range doc.Hosts {
		sn := Snap(&doc.Hosts[i])
		if sn.Live() {
			live++
		}
		if sn.HTTP > 0 {
			web++
		}
		snaps = append(snaps, sn)
	}
	var finished int64
	if final {
		finished = time.Now().Unix()
		if !doc.FinishedAt.IsZero() {
			finished = doc.FinishedAt.Unix()
		}
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE scans SET finished_at = ?, complete = ?, hosts = ?, live = ?, web = ?, report_gz = ? WHERE id = ?`,
		finished, final && doc.Complete, len(snaps), live, web, gz.Bytes(), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM hosts WHERE scan_id = ?`, id); err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO hosts (scan_id, name, snap) VALUES (?, ?, ?)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, sn := range snaps {
		b, _ := json.Marshal(sn)
		if _, err := stmt.ExecContext(ctx, id, sn.Name, string(b)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Save stores a scan in one go: Begin followed by a final Update.
func (s *Store) Save(ctx context.Context, doc report.Document, activeRan bool) (int64, error) {
	id, err := s.Begin(ctx, doc, activeRan)
	if err != nil {
		return 0, err
	}
	return id, s.Update(ctx, id, doc, true)
}

// Baseline is what earlier scans knew about a domain: the last complete
// scan's hosts plus first-seen times across all retained scans.
type Baseline struct {
	Scan      ScanInfo
	Hosts     map[string]HostSnap
	FirstSeen map[string]time.Time
	Seen      map[string]int // scans each name appeared in
}

// Baseline returns the latest complete scan of domain, or nil when there
// is none.
func (s *Store) Baseline(ctx context.Context, domain string) (*Baseline, error) {
	return s.BaselineBefore(ctx, domain, math.MaxInt64)
}

// BaselineBefore is Baseline as it was before scan id was saved: the
// latest complete scan older than it, with first-seen data from older
// scans only. It is what a stored scan is compared against.
func (s *Store) BaselineBefore(ctx context.Context, domain string, id int64) (*Baseline, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id, domain, started_at, finished_at, complete, active, hosts, live, web
		FROM scans WHERE domain = ? AND complete = 1 AND id < ? ORDER BY started_at DESC, id DESC LIMIT 1`, domain, id)
	info, err := scanInfo(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b := &Baseline{Scan: info, Hosts: map[string]HostSnap{}, FirstSeen: map[string]time.Time{}, Seen: map[string]int{}}
	rows, err := s.db.QueryContext(ctx, `SELECT name, snap FROM hosts WHERE scan_id = ?`, info.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name, js string
		if err := rows.Scan(&name, &js); err != nil {
			return nil, err
		}
		var sn HostSnap
		if json.Unmarshal([]byte(js), &sn) == nil {
			b.Hosts[name] = sn
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows2, err := s.db.QueryContext(ctx, `SELECT h.name, MIN(s.started_at), COUNT(*) FROM hosts h JOIN scans s ON s.id = h.scan_id
		WHERE s.domain = ? AND s.id < ? GROUP BY h.name`, domain, id)
	if err != nil {
		return nil, err
	}
	defer rows2.Close()
	for rows2.Next() {
		var name string
		var first int64
		var n int
		if err := rows2.Scan(&name, &first, &n); err != nil {
			return nil, err
		}
		b.FirstSeen[name], b.Seen[name] = time.Unix(first, 0), n
	}
	return b, rows2.Err()
}

// KnownNames lists names seen in any retained scan of domain, so a new
// scan can re-check them even if no source reports them again.
func (s *Store) KnownNames(ctx context.Context, domain string, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.name FROM hosts h JOIN scans s ON s.id = h.scan_id
		WHERE s.domain = ? GROUP BY h.name ORDER BY MAX(s.started_at) DESC LIMIT ?`, domain, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// Scans lists stored scans of domain, newest first.
func (s *Store) Scans(ctx context.Context, domain string, limit int) ([]ScanInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, domain, started_at, finished_at, complete, active, hosts, live, web
		FROM scans WHERE domain = ? ORDER BY started_at DESC, id DESC LIMIT ?`, domain, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanInfo
	for rows.Next() {
		in, err := scanInfo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// Latest lists the newest scan of each domain, most recent first.
func (s *Store) Latest(ctx context.Context, limit int) ([]ScanInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, domain, started_at, finished_at, complete, active, hosts, live, web
		FROM scans s WHERE id = (SELECT id FROM scans WHERE domain = s.domain ORDER BY started_at DESC, id DESC LIMIT 1)
		ORDER BY started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanInfo
	for rows.Next() {
		in, err := scanInfo(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// Recent lists domains by most recent scan.
func (s *Store) Recent(ctx context.Context, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT domain FROM scans GROUP BY domain ORDER BY MAX(started_at) DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Report returns the full stored report of a scan.
func (s *Store) Report(ctx context.Context, id int64) (*report.Document, error) {
	var gz []byte
	if err := s.db.QueryRowContext(ctx, `SELECT report_gz FROM scans WHERE id = ?`, id).Scan(&gz); err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, err
	}
	var doc report.Document
	if err := json.NewDecoder(io.LimitReader(zr, 1<<30)).Decode(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

type scanner interface{ Scan(...any) error }

func scanInfo(r scanner) (ScanInfo, error) {
	var in ScanInfo
	var started, finished int64
	err := r.Scan(&in.ID, &in.Domain, &started, &finished, &in.Complete, &in.Active, &in.Hosts, &in.Live, &in.Web)
	in.StartedAt = time.Unix(started, 0)
	if finished > 0 {
		in.FinishedAt = time.Unix(finished, 0)
	}
	return in, err
}

// Describe is a one line summary for lists.
func (in ScanInfo) Describe() string {
	var tags []string
	switch {
	case in.FinishedAt.IsZero():
		tags = append(tags, "running or interrupted")
	case !in.Complete:
		tags = append(tags, "partial")
	}
	if in.Active {
		tags = append(tags, "active")
	}
	t := ""
	if len(tags) > 0 {
		t = "  (" + strings.Join(tags, ", ") + ")"
	}
	return fmt.Sprintf("%s  %d hosts, %d live, %d web%s", in.StartedAt.Local().Format("2006-01-02 15:04"), in.Hosts, in.Live, in.Web, t)
}

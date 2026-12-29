package tui

import (
	"sync"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/codevoid048/dnsrex/internal/engine"
)

// eventsMsg delivers a batch of engine events. scan identifies which scan
// produced them so events from a cancelled scan never reach a newer one.
type eventsMsg struct {
	scan   int
	events []engine.Event
}

// Bridge buffers engine events and hands them to the program in batches, so
// a burst of thousands of host updates costs a handful of re-sorts and
// redraws instead of one per event.
type Bridge struct {
	mu   sync.Mutex
	buf  []engine.Event
	send func(tea.Msg)
	stop chan struct{}
	once sync.Once
	scan int
}

// NewBridge starts a flusher that sends batches for scan id every interval.
func NewBridge(p *tea.Program, interval time.Duration, id int) *Bridge {
	b := &Bridge{send: p.Send, stop: make(chan struct{}), scan: id}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				b.flush()
			case <-b.stop:
				b.flush()
				return
			}
		}
	}()
	return b
}

// Emit is safe for concurrent use and never blocks on the UI.
func (b *Bridge) Emit(e engine.Event) {
	b.mu.Lock()
	b.buf = append(b.buf, e)
	b.mu.Unlock()
	if _, done := e.(engine.DoneEvent); done {
		b.Close()
	}
}

// Close flushes pending events and stops the flusher.
func (b *Bridge) Close() { b.once.Do(func() { close(b.stop) }) }

func (b *Bridge) flush() {
	b.mu.Lock()
	batch := b.buf
	b.buf = nil
	b.mu.Unlock()
	if len(batch) > 0 {
		b.send(eventsMsg{scan: b.scan, events: batch})
	}
}

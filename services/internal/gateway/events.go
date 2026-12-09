package gateway

import (
	"bufio"
	"encoding/json"
	"os"
	"sync"
	"time"
)

// Event is a motion or security event stored locally on the gateway only.
type Event struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // motion_start | motion_end | security
	Camera string    `json:"camera,omitempty"`
	Action string    `json:"action,omitempty"` // security action
	Device string    `json:"device,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// EventStore is an append-only JSONL file with an in-memory ring.
type EventStore struct {
	mu   sync.Mutex
	f    *os.File
	ring []Event
	max  int
}

// OpenEventStore opens path (created 0600) and loads the tail into memory.
func OpenEventStore(path string) (*EventStore, error) {
	s := &EventStore{max: 5000}
	if f, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var e Event
			if json.Unmarshal(sc.Bytes(), &e) == nil {
				s.push(e)
			}
		}
		f.Close()
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	s.f = f
	return s, nil
}

func (s *EventStore) push(e Event) {
	s.ring = append(s.ring, e)
	if len(s.ring) > s.max {
		s.ring = s.ring[len(s.ring)-s.max:]
	}
}

// Add records an event.
func (s *EventStore) Add(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.push(e)
	if b, err := json.Marshal(e); err == nil {
		_, _ = s.f.Write(append(b, '\n'))
	}
}

// Security records a security audit event.
func (s *EventStore) Security(action, device, detail string) {
	if len(detail) > 200 {
		detail = detail[:200]
	}
	s.Add(Event{Kind: "security", Action: action, Device: device, Detail: detail})
}

// List returns newest-first events for camera ("" = all permitted) since t.
func (s *EventStore) List(camera string, since time.Time, limit int, allowed func(string) bool) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Event{}
	for i := len(s.ring) - 1; i >= 0 && len(out) < limit; i-- {
		e := s.ring[i]
		if e.Kind == "security" || e.Time.Before(since) {
			continue
		}
		if camera != "" && e.Camera != camera {
			continue
		}
		if !allowed(e.Camera) {
			continue
		}
		out = append(out, e)
	}
	return out
}

// ListSecurity returns newest-first security events.
func (s *EventStore) ListSecurity(limit int) []Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Event{}
	for i := len(s.ring) - 1; i >= 0 && len(out) < limit; i-- {
		if s.ring[i].Kind == "security" {
			out = append(out, s.ring[i])
		}
	}
	return out
}

// Close closes the file.
func (s *EventStore) Close() error { return s.f.Close() }

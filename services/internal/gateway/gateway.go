package gateway

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"eclipse.local/cctv/internal/media"
	"eclipse.local/cctv/internal/proto"
	"eclipse.local/cctv/internal/recording"
)

// Version of the gateway.
const Version = "0.1.0-mvp"

// Gateway wires all gateway subsystems together.
type Gateway struct {
	Cfg         *Config
	ID          *proto.Identity
	ACL         *ACL
	RecKeys     *recording.Keys
	Log         *slog.Logger
	Events      *EventStore
	Started     time.Time
	cloudAuthAt time.Time // last successful cloud authentication (guarded by mu)
	MediaOpt    media.Options

	mu       sync.Mutex
	sources  map[string]*media.Source // key camera|stream
	nonces   *NonceCache
	rtc      *RTC
	health   map[string]*CameraHealth
	cloudUp  bool
	cloudErr string
}

// New loads keys and state from the configured directories.
func New(cfg *Config, log *slog.Logger) (*Gateway, error) {
	id, created, err := proto.LoadOrCreateIdentity(proto.PrefixGateway, filepath.Join(cfg.KeysDir, "gateway.key"))
	if err != nil {
		return nil, fmt.Errorf("gateway identity: %w", err)
	}
	if created {
		log.Info("generated new gateway identity", "gateway_id", id.ID)
	}
	acl, err := LoadACL(filepath.Join(cfg.DataDir, "devices.json"))
	if err != nil {
		return nil, err
	}
	rk, err := recording.LoadOrCreateKeys(filepath.Join(cfg.KeysDir, "recording.agekey"))
	if err != nil {
		return nil, err
	}
	ev, err := OpenEventStore(filepath.Join(cfg.DataDir, "events.jsonl"))
	if err != nil {
		return nil, err
	}
	g := &Gateway{
		Cfg: cfg, ID: id, ACL: acl, RecKeys: rk, Log: log, Events: ev, Started: time.Now(),
		MediaOpt: media.DefaultOptions(),
		sources:  map[string]*media.Source{}, nonces: NewNonceCache(2 * proto.MaxClockSkew),
		health: map[string]*CameraHealth{},
	}
	return g, nil
}

// Source returns (creating lazily) the shared source for camera×stream.
func (g *Gateway) Source(camID, stream string) (*media.Source, error) {
	if stream != "main" && stream != "sub" {
		return nil, errors.New("invalid stream")
	}
	cam, ok := g.Cfg.Camera(camID)
	if !ok || !cam.Enabled {
		return nil, errors.New("unknown or disabled camera")
	}
	key := camID + "|" + stream
	g.mu.Lock()
	defer g.mu.Unlock()
	if s, ok := g.sources[key]; ok {
		return s, nil
	}
	s := media.NewSource(camID, stream, func() (string, error) { return g.Cfg.StreamURL(cam, stream) }, g.MediaOpt, g.Log)
	g.sources[key] = s
	return s, nil
}

// SourceStats returns stats for all sources that have been used.
func (g *Gateway) SourceStats() []media.Stats {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]media.Stats, 0, len(g.sources))
	for _, s := range g.sources {
		out = append(out, s.Stats())
	}
	return out
}

func (g *Gateway) sourceStats(camID, stream string) (media.Stats, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.sources[camID+"|"+stream]
	if !ok {
		return media.Stats{}, false
	}
	return s.Stats(), true
}

func (g *Gateway) setCloudState(up bool, err string) {
	g.mu.Lock()
	g.cloudUp, g.cloudErr = up, err
	if up {
		g.cloudAuthAt = time.Now()
	}
	g.mu.Unlock()
}

// CloudState reports cloud connectivity.
func (g *Gateway) CloudState() (bool, string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cloudUp, g.cloudErr
}

// Run starts all background workers and blocks until ctx is done.
func (g *Gateway) Run(ctx context.Context) error {
	rtc, err := NewRTC(g)
	if err != nil {
		return err
	}
	g.rtc = rtc
	g.ACL.OnRevoke(func(id string) { rtc.CloseDevice(id, "device access changed") })
	var wg sync.WaitGroup
	start := func(f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	start(g.healthLoop)
	start(g.recordLoop)
	start(g.motionLoop)
	start(g.runLocalAPI)
	if g.Cfg.CloudURL != "" {
		start(g.cloudLoop)
	} else {
		g.Log.Warn("no cloud_url configured: remote signaling disabled")
	}
	<-ctx.Done()
	rtc.CloseAll("shutdown")
	g.mu.Lock()
	for _, s := range g.sources {
		s.Shutdown()
	}
	g.mu.Unlock()
	wg.Wait()
	return nil
}

// RTC exposes the WebRTC subsystem (tests).
func (g *Gateway) RTC() *RTC { return g.rtc }

// NonceCache remembers nonces for replay protection.
type NonceCache struct {
	mu   sync.Mutex
	ttl  time.Duration
	seen map[string]time.Time
}

// NewNonceCache creates a cache whose entries live for ttl.
func NewNonceCache(ttl time.Duration) *NonceCache {
	return &NonceCache{ttl: ttl, seen: map[string]time.Time{}}
}

// Use records key and returns false if it was already used.
func (n *NonceCache) Use(key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	if len(n.seen) > 4096 {
		for k, t := range n.seen {
			if now.Sub(t) > n.ttl {
				delete(n.seen, k)
			}
		}
	}
	if t, ok := n.seen[key]; ok && now.Sub(t) <= n.ttl {
		return false
	}
	if len(n.seen) >= 1<<16 { // still full of fresh nonces: refuse rather than grow without bound
		return false
	}
	n.seen[key] = now
	return true
}

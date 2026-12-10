package gateway

import (
	"context"
	"errors"
	"net"
	"strconv"
	"sync"
	"time"

	"eclipse.local/cctv/internal/media"
	"eclipse.local/cctv/internal/onvif"
	"eclipse.local/cctv/internal/recording"
	"eclipse.local/cctv/internal/redact"
)

// CameraHealth is the periodic reachability view of a camera.
type CameraHealth struct {
	Online     bool      `json:"online"`
	RTSPOpen   bool      `json:"rtsp_open"`
	ONVIFOpen  bool      `json:"onvif_open"`
	LatencyMs  int64     `json:"tcp_latency_ms"`
	CheckedAt  time.Time `json:"checked_at"`
	Since      time.Time `json:"since"` // when Online last changed
	Recording  bool      `json:"recording"`
	MotionSub  string    `json:"motion_subscription,omitempty"`
	LastMotion time.Time `json:"last_motion,omitzero"`
}

// Health returns a copy of a camera's health.
func (g *Gateway) Health(id string) *CameraHealth {
	g.mu.Lock()
	defer g.mu.Unlock()
	h, ok := g.health[id]
	if !ok {
		return nil
	}
	c := *h
	return &c
}

func (g *Gateway) updateHealth(id string, f func(h *CameraHealth)) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h, ok := g.health[id]
	if !ok {
		h = &CameraHealth{}
		g.health[id] = h
	}
	f(h)
}

func tcpProbe(host string, port int, timeout time.Duration) (bool, time.Duration) {
	start := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false, 0
	}
	_ = c.Close()
	return true, time.Since(start)
}

// healthLoop probes camera TCP ports (connect only; no authentication, no RTSP session).
func (g *Gateway) healthLoop(ctx context.Context) {
	interval := time.Duration(g.Cfg.HealthInterval) * time.Second
	if interval < 5*time.Second {
		interval = 5 * time.Second
	}
	check := func() {
		var wg sync.WaitGroup
		sem := make(chan struct{}, 6)
		for i := range g.Cfg.Cameras {
			cam := g.Cfg.Cameras[i]
			if !cam.Enabled {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				rtsp, lat := tcpProbe(cam.Host, cam.RTSPPort, 2*time.Second)
				onv := false
				if cam.ONVIFPort > 0 {
					onv, _ = tcpProbe(cam.ONVIFAddr(), cam.ONVIFPort, 2*time.Second)
				}
				g.updateHealth(cam.ID, func(h *CameraHealth) {
					if h.Online != rtsp || h.Since.IsZero() {
						h.Since = time.Now().UTC()
						if !h.CheckedAt.IsZero() {
							state := "camera_offline"
							if rtsp {
								state = "camera_online"
							}
							g.Events.Add(Event{Kind: state, Camera: cam.ID})
						}
					}
					h.Online, h.RTSPOpen, h.ONVIFOpen, h.LatencyMs, h.CheckedAt = rtsp, rtsp, onv, lat.Milliseconds(), time.Now().UTC()
				})
			}()
		}
		wg.Wait()
	}
	check()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			check()
		}
	}
}

// recordLoop runs one recorder per camera with Record=true.
func (g *Gateway) recordLoop(ctx context.Context) {
	var wg sync.WaitGroup
	for i := range g.Cfg.Cameras {
		cam := g.Cfg.Cameras[i]
		if !cam.Enabled || !cam.Record {
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); g.recordCamera(ctx, &cam) }()
	}
	// retention
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		first := true
		for {
			for _, cam := range g.Cfg.Cameras {
				n, _ := recording.Prune(g.Cfg.RecordingsDir, cam.ID, time.Duration(g.Cfg.RetentionHours)*time.Hour, int64(g.Cfg.RetentionMB)<<20)
				if n > 0 {
					g.Log.Info("retention pruned segments", "camera", cam.ID, "count", n)
				}
				// only on the first pass (process start): older .part files are leftovers of a previous
				// process; later passes could hit a live writer whose camera has stalled (review 03 R3-08)
				if first {
					if p := recording.PruneParts(g.Cfg.RecordingsDir, cam.ID, 3*time.Duration(g.Cfg.SegmentSeconds)*time.Second+time.Minute); p > 0 {
						g.Log.Info("removed stale unfinished segments", "camera", cam.ID, "count", p)
					}
				}
			}
			first = false
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
	wg.Wait()
}

func (g *Gateway) recordCamera(ctx context.Context, cam *CameraConfig) {
	src, err := g.Source(cam.ID, cam.RecordStream)
	if err != nil {
		g.Log.Error("recorder: no source", "camera", cam.ID, "err", err.Error())
		return
	}
	sub := src.Subscribe("recorder", true)
	defer sub.Close()
	seg := time.Duration(g.Cfg.SegmentSeconds) * time.Second
	var w *recording.Writer
	var base time.Duration
	closeSeg := func() {
		if w != nil {
			if err := w.Close(); err != nil {
				g.Log.Warn("recorder: close segment", "camera", cam.ID, "err", err.Error())
			}
			w = nil
		}
	}
	defer closeSeg()
	g.updateHealth(cam.ID, func(h *CameraHealth) { h.Recording = true })
	defer g.updateHealth(cam.ID, func(h *CameraHealth) { h.Recording = false })
	for {
		select {
		case <-ctx.Done():
			return
		case au, ok := <-sub.C:
			if !ok {
				return
			}
			// Rotate on a keyframe once the segment is long enough, so every segment starts with IDR.
			if au.Key && (w == nil || au.PTS-base >= seg) {
				closeSeg()
				w, err = recording.Create(g.Cfg.RecordingsDir, cam.ID, time.Now(), g.RecKeys.Recipient)
				if err != nil {
					g.Log.Error("recorder: create segment", "camera", cam.ID, "err", err.Error())
					time.Sleep(5 * time.Second)
					continue
				}
				base = au.PTS
			}
			if w == nil {
				continue
			}
			if err := w.WriteAU(au.PTS-base, au.Key, media.AnnexB(au.NALUs)); err != nil {
				g.Log.Error("recorder: write", "camera", cam.ID, "err", err.Error())
				w.Abort()
				w = nil
			}
		}
	}
}

// motionLoop subscribes to ONVIF PullPoint motion events for cameras with MotionEvents=true.
func (g *Gateway) motionLoop(ctx context.Context) {
	var wg sync.WaitGroup
	for i := range g.Cfg.Cameras {
		cam := g.Cfg.Cameras[i]
		if !cam.Enabled || !cam.MotionEvents || cam.ONVIFPort == 0 {
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); g.motionCamera(ctx, &cam) }()
	}
	wg.Wait()
}

func (g *Gateway) motionCamera(ctx context.Context, cam *CameraConfig) {
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		err := g.motionSession(ctx, cam)
		wait := backoff
		if errors.Is(err, onvif.ErrUnauthorized) {
			wait = 10 * time.Minute // never hammer a camera with failing credentials
		}
		g.updateHealth(cam.ID, func(h *CameraHealth) { h.MotionSub = "error: " + redact.Error(err) })
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if backoff < 5*time.Minute {
			backoff *= 2
		}
	}
}

func (g *Gateway) motionSession(ctx context.Context, cam *CameraConfig) error {
	pw, err := g.Cfg.ReadSecret(cam.PasswordSecret)
	if err != nil {
		return err
	}
	c := onvif.New(cam.ONVIFAddr(), cam.ONVIFPort, cam.Username, pw)
	if _, err := c.SyncClock(ctx); err != nil {
		return err
	}
	if _, err := c.GetCapabilities(ctx); err != nil {
		return err
	}
	pp, err := c.CreatePullPoint(ctx)
	if err != nil {
		return err
	}
	defer func() {
		cctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = pp.Unsubscribe(cctx)
		cancel()
	}()
	g.updateHealth(cam.ID, func(h *CameraHealth) { h.MotionSub = "active" })
	lastRenew := time.Now()
	active := false
	for ctx.Err() == nil {
		evs, err := pp.Pull(ctx, 10*time.Second)
		if err != nil {
			return err
		}
		for _, e := range evs {
			if e.Active == active {
				continue
			}
			active = e.Active
			kind := "motion_end"
			if e.Active {
				kind = "motion_start"
				g.updateHealth(cam.ID, func(h *CameraHealth) { h.LastMotion = e.Time })
			}
			g.Events.Add(Event{Time: e.Time, Kind: kind, Camera: cam.ID})
		}
		if time.Since(lastRenew) > 60*time.Second {
			if err := pp.Renew(ctx); err != nil {
				return err
			}
			lastRenew = time.Now()
		}
	}
	return ctx.Err()
}

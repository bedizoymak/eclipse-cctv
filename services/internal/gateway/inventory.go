package gateway

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"eclipse.local/cctv/internal/media"
	"eclipse.local/cctv/internal/onvif"
	"eclipse.local/cctv/internal/redact"
)

// StreamProbe is the measured result of playing one stream for a few seconds.
type StreamProbe struct {
	Path        string  `json:"path"`
	Status      string  `json:"status"` // ok | auth_failed | unsupported_codec | error | not_tested
	Codec       string  `json:"codec,omitempty"`
	Width       int     `json:"width,omitempty"`
	Height      int     `json:"height,omitempty"`
	FPS         float64 `json:"measured_fps,omitempty"`
	BitrateKbps float64 `json:"measured_bitrate_kbps,omitempty"`
	GOPms       int64   `json:"gop_ms,omitempty"`
	ConnectMs   int64   `json:"connect_to_first_keyframe_ms,omitempty"`
	Frames      uint64  `json:"frames,omitempty"`
	RTPLost     uint64  `json:"rtp_lost,omitempty"`
	Error       string  `json:"error,omitempty"`
}

// InventoryEntry is the inventory record of one camera (no credentials, no serial numbers).
type InventoryEntry struct {
	ID           string                  `json:"id"`
	Host         string                  `json:"ip"`
	ProbedAt     time.Time               `json:"probed_at"`
	RTSPOpen     bool                    `json:"rtsp_port_open"`
	ONVIFOpen    bool                    `json:"onvif_port_open"`
	TCPLatencyMs int64                   `json:"tcp_latency_ms"`
	ONVIFAuth    string                  `json:"onvif_auth"` // ok | failed | error | not_tested
	Device       *onvif.DeviceInfo       `json:"device,omitempty"`
	Capabilities *onvif.Capabilities     `json:"capabilities,omitempty"`
	Profiles     []onvif.Profile         `json:"profiles,omitempty"`
	ClockSkewS   float64                 `json:"clock_skew_s"`
	Streams      map[string]*StreamProbe `json:"streams"`
	ONVIFError   string                  `json:"onvif_error,omitempty"`
	DurationMs   int64                   `json:"probe_duration_ms"`
}

// InventoryOptions controls probing.
type InventoryOptions struct {
	PlaySeconds int  // per stream; 0 = DESCRIBE-only metadata via a 3s play
	Parallel    int  // cameras probed concurrently
	SkipStreams bool // ONVIF only
}

// Inventory probes the configured cameras using read-only operations only.
func (g *Gateway) Inventory(ctx context.Context, opt InventoryOptions) []InventoryEntry {
	if opt.Parallel <= 0 {
		opt.Parallel = 3
	}
	if opt.PlaySeconds <= 0 {
		opt.PlaySeconds = 6
	}
	out := make([]InventoryEntry, len(g.Cfg.Cameras))
	sem := make(chan struct{}, opt.Parallel)
	var wg sync.WaitGroup
	for i := range g.Cfg.Cameras {
		cam := &g.Cfg.Cameras[i]
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			out[i] = g.probeCamera(ctx, cam, opt)
			g.Log.Info("probed", "camera", cam.ID, "rtsp", out[i].RTSPOpen, "onvif_auth", out[i].ONVIFAuth)
		}(i)
	}
	wg.Wait()
	return out
}

func (g *Gateway) probeCamera(ctx context.Context, cam *CameraConfig, opt InventoryOptions) InventoryEntry {
	t0 := time.Now()
	e := InventoryEntry{ID: cam.ID, Host: cam.Host, ProbedAt: t0.UTC(), ONVIFAuth: "not_tested", Streams: map[string]*StreamProbe{}}
	var lat time.Duration
	e.RTSPOpen, lat = tcpProbe(cam.Host, cam.RTSPPort, 3*time.Second)
	e.TCPLatencyMs = lat.Milliseconds()
	if cam.ONVIFPort > 0 {
		e.ONVIFOpen, _ = tcpProbe(cam.ONVIFAddr(), cam.ONVIFPort, 3*time.Second)
	}
	pw, perr := g.Cfg.ReadSecret(cam.PasswordSecret)
	authFailed := false
	if e.ONVIFOpen && perr == nil {
		c := onvif.New(cam.ONVIFAddr(), cam.ONVIFPort, cam.Username, pw)
		if dt, err := c.SyncClock(ctx); err == nil && !dt.IsZero() {
			e.ClockSkewS = time.Until(dt).Seconds()
		}
		di, err := c.GetDeviceInformation(ctx)
		switch {
		case errors.Is(err, onvif.ErrUnauthorized):
			e.ONVIFAuth, authFailed = "failed", true
		case err != nil:
			e.ONVIFAuth, e.ONVIFError = "error", redact.Error(err)
		default:
			e.ONVIFAuth, e.Device = "ok", di
			if caps, err := c.GetCapabilities(ctx); err == nil {
				e.Capabilities = caps
			} else {
				e.ONVIFError = redact.Error(err)
			}
			if profs, err := c.GetProfiles(ctx); err == nil {
				for j := range profs {
					if p, err := c.GetStreamURIPath(ctx, profs[j].Token); err == nil {
						profs[j].StreamPath = p
					}
				}
				e.Profiles = profs
			} else if e.ONVIFError == "" {
				e.ONVIFError = redact.Error(err)
			}
		}
	}
	for _, st := range []string{"main", "sub"} {
		path := cam.SubPath
		if st == "main" {
			path = cam.MainPath
		}
		sp := &StreamProbe{Path: path, Status: "not_tested"}
		e.Streams[st] = sp
		// Never attempt RTSP with credentials that ONVIF already rejected (lockout protection).
		if opt.SkipStreams || !e.RTSPOpen || authFailed {
			if authFailed {
				sp.Error = "skipped: ONVIF authentication failed"
			}
			continue
		}
		g.probeStream(ctx, cam, st, opt.PlaySeconds, sp)
		if sp.Status == "auth_failed" {
			authFailed = true
		}
	}
	e.DurationMs = time.Since(t0).Milliseconds()
	return e
}

func (g *Gateway) probeStream(ctx context.Context, cam *CameraConfig, stream string, secs int, sp *StreamProbe) {
	opt := media.DefaultOptions()
	opt.IdleTimeout = time.Second
	opt.AuthBackoff = time.Hour
	opt.MaxBackoff = time.Hour
	opt.MinBackoff = time.Hour // probe = single attempt
	src := media.NewSource(cam.ID, stream, func() (string, error) { return g.Cfg.StreamURL(cam, stream) }, opt, slog.New(slog.DiscardHandler))
	defer src.Shutdown()
	sub := src.Subscribe("inventory", false)
	defer sub.Close()
	deadline := time.After(time.Duration(secs+8) * time.Second)
	var firstFrame time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-deadline:
			g.fillProbe(src.Stats(), sp, firstFrame)
			return
		case _, ok := <-sub.C:
			if !ok {
				g.fillProbe(src.Stats(), sp, firstFrame)
				return
			}
			if firstFrame.IsZero() {
				firstFrame = time.Now()
			}
			if time.Since(firstFrame) >= time.Duration(secs)*time.Second {
				g.fillProbe(src.Stats(), sp, firstFrame)
				return
			}
		}
		st := src.Stats()
		if st.State == media.StateAuthFailed || st.State == media.StateUnsupported || st.State == media.StateBackoff {
			g.fillProbe(st, sp, firstFrame)
			return
		}
	}
}

func (g *Gateway) fillProbe(st media.Stats, sp *StreamProbe, first time.Time) {
	sp.Codec, sp.Width, sp.Height, sp.GOPms, sp.ConnectMs, sp.Frames, sp.RTPLost = st.Codec, st.Width, st.Height, st.GOPms, st.ConnectMs, st.Frames, st.RTPLost
	if !first.IsZero() && st.Frames > 1 {
		el := time.Since(first).Seconds()
		sp.FPS = float64(st.Frames-1) / el
		sp.BitrateKbps = st.BitrateKbps
	}
	switch {
	case st.State == media.StateAuthFailed:
		sp.Status = "auth_failed"
	case st.State == media.StateUnsupported:
		sp.Status, sp.Error = "unsupported_codec", st.LastError
	case st.Frames > 0:
		sp.Status = "ok"
	default:
		sp.Status, sp.Error = "error", st.LastError
		if sp.Error == "" {
			sp.Error = "no frames received"
		}
	}
}

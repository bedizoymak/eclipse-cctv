package gateway

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"eclipse.local/cctv/internal/proto"
	"eclipse.local/cctv/internal/redact"
)

// cloudLoop keeps an outbound WebSocket to the cloud with exponential back-off.
func (g *Gateway) cloudLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		start := time.Now()
		err := g.cloudSession(ctx)
		g.setCloudState(false, redact.Error(err))
		if ctx.Err() != nil {
			return
		}
		g.mu.Lock()
		authed := g.cloudAuthAt.After(start)
		g.mu.Unlock()
		if authed || time.Since(start) > time.Minute {
			backoff = time.Second // the link worked: the next failure is a fresh outage (e.g. cloud restart)
		}
		wait := backoff + time.Duration(mrand.Int64N(int64(backoff/2)+1))
		g.Log.Warn("cloud link down", "err", redact.Error(err), "retry_in", wait.Round(time.Millisecond).String())
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if backoff *= 2; backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

func (g *Gateway) enrollToken() string {
	if v := os.Getenv("ECLIPSE_ENROLL_TOKEN"); v != "" {
		return v
	}
	v, _ := g.Cfg.ReadSecret("enroll_token")
	return v
}

func (g *Gateway) cloudSession(ctx context.Context) error {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(dctx, g.Cfg.CloudURL, &websocket.DialOptions{HTTPHeader: http.Header{"User-Agent": {"EclipseGateway/" + Version}}})
	if err != nil {
		return err
	}
	conn.SetReadLimit(1 << 20)
	defer conn.CloseNow()

	var ch proto.CloudMsg
	if err := wsjson.Read(dctx, conn, &ch); err != nil {
		return err
	}
	if ch.T != "challenge" || len(ch.Nonce) < 16 {
		return errors.New("cloud: expected challenge")
	}
	ts := proto.Now()
	sig, err := g.ID.Sign(proto.GatewayAuthMessage(ch.Nonce, g.ID.ID, ts))
	if err != nil {
		return err
	}
	auth := proto.CloudMsg{T: "auth", GatewayID: g.ID.ID, SPKI: proto.B64(g.ID.SPKI), TS: ts, Sig: proto.B64(sig), Version: Version}
	if _, err := os.Stat(filepath.Join(g.Cfg.DataDir, "enrolled")); err != nil {
		auth.EnrollToken = g.enrollToken()
	}
	if err := wsjson.Write(dctx, conn, auth); err != nil {
		return err
	}
	var ok proto.CloudMsg
	if err := wsjson.Read(dctx, conn, &ok); err != nil {
		return err
	}
	if ok.T != "auth.ok" {
		return errors.New("cloud rejected gateway: " + ok.Error)
	}
	_ = os.WriteFile(filepath.Join(g.Cfg.DataDir, "enrolled"), []byte(ok.Account+"\n"), 0o600)
	// The enrollment token is single-use and now spent: remove it where we can (read-only Docker
	// secrets cannot be removed; they are never read again once data/enrolled exists).
	if g.Cfg.SecretsDir != "" {
		_ = os.Remove(filepath.Join(g.Cfg.SecretsDir, "enroll_token"))
	}
	g.rtc.SetICEServers(ok.ICE)
	g.setCloudState(true, "")
	g.Log.Info("connected to cloud", "gateway_id", g.ID.ID)

	var wmu sync.Mutex
	write := func(m proto.CloudMsg) error {
		wmu.Lock()
		defer wmu.Unlock()
		wctx, c := context.WithTimeout(ctx, 10*time.Second)
		defer c()
		return wsjson.Write(wctx, conn, m)
	}
	sctx, scancel := context.WithCancel(ctx)
	defer scancel()
	go func() { // heartbeat
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-t.C:
				// Only coarse counters leave the site; camera names/health stay local (E2E RPC only).
				_ = write(proto.CloudMsg{T: "hb", Stats: map[string]any{"sessions": len(g.rtc.Sessions()), "uptime_s": int(time.Since(g.Started).Seconds())}})
				pctx, c := context.WithTimeout(sctx, 10*time.Second)
				err := conn.Ping(pctx)
				c()
				if err != nil {
					conn.CloseNow()
					return
				}
			}
		}
	}()
	sem := make(chan struct{}, 16)
	for {
		var m proto.CloudMsg
		if err := wsjson.Read(ctx, conn, &m); err != nil {
			return err
		}
		switch m.T {
		case "req":
			select {
			case sem <- struct{}{}:
			default:
				_ = write(proto.CloudMsg{T: "res", ID: m.ID, Error: ErrBusy.Error()})
				continue
			}
			go func(m proto.CloudMsg) {
				defer func() { <-sem }()
				rctx, c := context.WithTimeout(sctx, 20*time.Second)
				defer c()
				res := proto.CloudMsg{T: "res", ID: m.ID}
				var env *proto.Envelope
				var err error
				switch m.Kind {
				case "signal":
					env, err = g.rtc.HandleOffer(rctx, m.Env, m.ICE)
				case "pair":
					env, err = g.HandlePair(m.Env)
				case "close":
					err = g.rtc.HandleClose(m.Env)
				default:
					err = errors.New("unknown request")
				}
				res.Env = env
				if err != nil {
					res.Error = err.Error()
				}
				_ = write(res)
			}(m)
		case "device.suspend":
			// Deny-only: the cloud may suspend, never grant or un-suspend.
			if _, ok := g.ACL.Get(m.Device); ok {
				g.ACL.Suspend(m.Device)
				g.Events.Security("device_suspended_by_cloud", m.Device, "")
				g.Log.Info("device suspended by cloud", "device", m.Device)
			}
		case "ice":
			g.rtc.SetICEServers(m.ICE)
		}
	}
}

// ---- local API (health/metrics; admin endpoints loopback-only + token) ----

func (g *Gateway) adminToken() (string, error) {
	p := filepath.Join(g.Cfg.KeysDir, "admin.token")
	if b, err := os.ReadFile(p); err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(buf)
	return tok, os.WriteFile(p, []byte(tok+"\n"), 0o600)
}

func (g *Gateway) runLocalAPI(ctx context.Context) {
	tok, err := g.adminToken()
	if err != nil {
		g.Log.Error("admin token", "err", err.Error())
		return
	}
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		up, _ := g.CloudState()
		online := 0
		for _, c := range g.Cfg.Cameras {
			if h := g.Health(c.ID); h != nil && h.Online {
				online++
			}
		}
		writeJSON(w, 200, map[string]any{"ok": true, "gateway_id": g.ID.ID, "version": Version, "cloud_connected": up,
			"cameras": len(g.Cfg.Cameras), "cameras_online": online, "sessions": len(g.rtc.Sessions())})
	})
	admin := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			host, _, _ := net.SplitHostPort(r.RemoteAddr)
			ip := net.ParseIP(host)
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if ip == nil || !ip.IsLoopback() || subtle.ConstantTimeCompare([]byte(got), []byte(tok)) != 1 {
				writeJSON(w, 403, map[string]string{"error": "forbidden"})
				return
			}
			h(w, r)
		}
	}
	// Metrics reveal who watches which camera: admin token + loopback, like the admin endpoints.
	mux.HandleFunc("GET /metrics", admin(func(w http.ResponseWriter, r *http.Request) {
		hs := map[string]*CameraHealth{}
		for _, c := range g.Cfg.Cameras {
			hs[c.ID] = g.Health(c.ID)
		}
		writeJSON(w, 200, map[string]any{"sources": g.SourceStats(), "sessions": g.rtc.Sessions(), "health": hs})
	}))
	var body struct {
		Role    string   `json:"role"`
		Cameras []string `json:"cameras"`
		TTLMin  int      `json:"ttl_min"`
		SPKI    string   `json:"spki"`
		Name    string   `json:"name"`
	}
	decode := func(r *http.Request) error {
		body.Role, body.Cameras, body.TTLMin, body.SPKI, body.Name = "", nil, 0, "", ""
		return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 64<<10)).Decode(&body)
	}
	var amu sync.Mutex
	mux.HandleFunc("POST /admin/pairings", admin(func(w http.ResponseWriter, r *http.Request) {
		amu.Lock()
		defer amu.Unlock()
		if err := decode(r); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json"})
			return
		}
		if len(body.Cameras) == 0 {
			body.Cameras = []string{"*"}
		}
		sec, err := g.ACL.NewPairing(body.Role, body.Cameras, time.Duration(body.TTLMin)*time.Minute)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		g.Events.Security("pairing_code_created", "local-cli", body.Role)
		writeJSON(w, 200, map[string]any{"code": proto.FormatPairingCode(g.ID.ID, sec), "gateway_id": g.ID.ID, "role": body.Role, "cameras": body.Cameras})
	}))
	mux.HandleFunc("GET /admin/devices", admin(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, g.ACL.List())
	}))
	mux.HandleFunc("POST /admin/devices/{id}/{action}", admin(func(w http.ResponseWriter, r *http.Request) {
		amu.Lock()
		defer amu.Unlock()
		id := r.PathValue("id")
		var err error
		switch r.PathValue("action") {
		case "revoke":
			err = g.ACL.Revoke(id)
			g.Events.Security("device_revoked", id, "local-cli")
		case "unsuspend":
			err = g.ACL.Unsuspend(id)
			g.Events.Security("device_unsuspended", id, "local-cli")
		case "cameras":
			if err = decode(r); err == nil {
				err = g.ACL.SetCameras(id, body.Cameras)
				g.Events.Security("device_cameras_changed", id, "local-cli")
			}
		default:
			err = errors.New("unknown action")
		}
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}))
	srv := &http.Server{Addr: g.Cfg.LocalAPIAddr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	g.Log.Info("local api listening", "addr", g.Cfg.LocalAPIAddr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		g.Log.Error("local api", "err", err.Error())
	}
}

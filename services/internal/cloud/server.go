// Package cloud is Eclipse Cloud: passkey authentication, account/device/gateway registry,
// signaling relay (envelopes are forwarded unchanged), TURN credentials and the audit log.
// The cloud is treated as untrusted for media confidentiality: it never sees media keys.
package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/time/rate"
)

// Config for the cloud service.
type Config struct {
	Listen        string
	DSN           string
	PublicOrigin  string // e.g. http://localhost:18080 (exact Origin expected from browsers)
	RPID          string // WebAuthn relying party id, e.g. localhost
	CookieSecure  bool
	WebDir        string
	TURNSecret    string
	TURNURLs      []string
	STUNURLs      []string
	DataDir       string
	TrustProxy    bool
	AppOrigins    []string // packaged native/TV app origins allowed for cookieless Bearer requests (CORS)
	SessionIdle   time.Duration
	SessionMax    time.Duration
	DeviceSession time.Duration
}

// ConfigFromEnv reads ECLIPSE_* variables.
func ConfigFromEnv() Config {
	get := func(k, d string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return d
	}
	split := func(s string) []string {
		var out []string
		for _, x := range strings.Split(s, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	c := Config{
		Listen:       get("ECLIPSE_LISTEN", ":18080"),
		DSN:          get("ECLIPSE_DATABASE_URL", ""),
		PublicOrigin: get("ECLIPSE_PUBLIC_ORIGIN", "http://localhost:18080"),
		RPID:         get("ECLIPSE_RP_ID", "localhost"),
		CookieSecure: get("ECLIPSE_COOKIE_SECURE", "true") == "true",
		WebDir:       get("ECLIPSE_WEB_DIR", "/web"),
		TURNURLs:     split(get("ECLIPSE_TURN_URLS", "")),
		STUNURLs:     split(get("ECLIPSE_STUN_URLS", "")),
		DataDir:      get("ECLIPSE_DATA_DIR", "/data"),
		TrustProxy:   get("ECLIPSE_TRUST_PROXY", "false") == "true",
		AppOrigins:   splitList(get("ECLIPSE_APP_ORIGINS", "")),
		SessionIdle:  30 * time.Minute, SessionMax: 12 * time.Hour, DeviceSession: 30 * time.Minute,
	}
	if b, err := os.ReadFile(get("ECLIPSE_TURN_SECRET_FILE", "/run/secrets/turn_secret")); err == nil {
		c.TURNSecret = strings.TrimSpace(string(b))
	} else {
		c.TURNSecret = os.Getenv("ECLIPSE_TURN_SECRET")
	}
	if c.DSN == "" {
		if b, err := os.ReadFile(get("ECLIPSE_DATABASE_URL_FILE", "/run/secrets/database_url")); err == nil {
			c.DSN = strings.TrimSpace(string(b))
		}
	}
	return c
}

// Server is the HTTP server.
type Server struct {
	Cfg   Config
	Store *Store
	Log   *slog.Logger
	WA    *webauthn.WebAuthn
	Hub   *Hub

	ceremonies sync.Map // id -> *ceremony (WebAuthn session data, 5 min)
	challenges sync.Map // device-auth nonce -> expiry
	limiters   sync.Map // key -> *limiterEntry
}

// New constructs the server.
func New(cfg Config, st *Store, log *slog.Logger) (*Server, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: "Eclipse CCTV",
		RPID:          cfg.RPID,
		RPOrigins:     []string{cfg.PublicOrigin},
	})
	if err != nil {
		return nil, err
	}
	s := &Server{Cfg: cfg, Store: st, Log: log, WA: wa}
	s.Hub = NewHub(s)
	return s, nil
}

// Handler returns the full HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	api := func(pattern string, h http.HandlerFunc) { mux.HandleFunc(pattern, h) }

	api("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		ctx, c := context.WithTimeout(r.Context(), 2*time.Second)
		defer c()
		dbOK := s.Store.DB.Ping(ctx) == nil
		code := 200
		if !dbOK {
			code = 503
		}
		writeJSON(w, code, map[string]any{"ok": dbOK, "gateways_online": s.Hub.Count(), "time": time.Now().UTC()})
	})
	api("GET /api/time", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"now_ms": time.Now().UnixMilli()})
	})
	// setup & passkeys
	api("GET /api/setup/status", s.handleSetupStatus)
	api("POST /api/setup/begin", s.limit("auth", s.handleSetupBegin))
	api("POST /api/setup/finish", s.limit("auth", s.handleSetupFinish))
	api("POST /api/register/begin", s.limit("auth", s.handleInviteBegin))
	api("POST /api/register/finish", s.limit("auth", s.handleInviteFinish))
	api("POST /api/login/begin", s.limit("auth", s.handleLoginBegin))
	api("POST /api/login/finish", s.limit("auth", s.handleLoginFinish))
	api("POST /api/logout", s.authed(s.handleLogout))
	api("GET /api/me", s.authed(s.handleMe))
	api("POST /api/invites", s.owner(s.handleCreateInvite))
	// devices
	api("GET /api/devices", s.authed(s.handleListDevices))
	api("POST /api/devices", s.passkeyOnly(s.handleRegisterDevice))
	api("DELETE /api/devices/{id}", s.authed(s.handleRevokeDevice))
	api("POST /api/device-links", s.passkeyOnly(s.handleCreateDeviceLink))
	api("POST /api/device-links/redeem", s.limit("auth", s.handleRedeemDeviceLink))
	api("POST /api/device-auth/challenge", s.limit("auth", s.handleDeviceChallenge))
	api("POST /api/device-auth/verify", s.limit("auth", s.handleDeviceVerify))
	// gateways & signaling
	api("GET /api/gateways", s.authed(s.handleListGateways))
	api("POST /api/gateways/enrollments", s.owner(s.handleCreateEnrollment))
	api("DELETE /api/gateways/{id}", s.owner(s.handleDeleteGateway))
	api("POST /api/gateways/{id}/signal", s.limit("signal", s.authed(s.handleSignal("signal"))))
	api("POST /api/gateways/{id}/pair", s.limit("pair", s.authed(s.handleSignal("pair"))))
	api("POST /api/gateways/{id}/close", s.limit("signal", s.authed(s.handleSignal("close"))))
	api("GET /api/ice", s.authed(s.handleICE))
	api("GET /api/audit", s.owner(s.handleAudit))
	mux.HandleFunc("GET /ws/gateway", s.Hub.ServeGateway)

	// static web app
	// ECLIPSE_WEB_DIR=none: the cloud serves no client code at all (review 02 H-1). Viewers then
	// load the web app from a separately served/pinned origin listed in ECLIPSE_APP_ORIGINS.
	if st, err := os.Stat(s.Cfg.WebDir); s.Cfg.WebDir != "none" && err == nil && st.IsDir() {
		fsrv := http.FileServer(http.Dir(s.Cfg.WebDir))
		mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			p := filepath.Join(s.Cfg.WebDir, filepath.Clean("/"+r.URL.Path))
			if fi, err := os.Stat(p); err != nil || fi.IsDir() {
				if strings.HasPrefix(r.URL.Path, "/assets/") {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				http.ServeFile(w, r, filepath.Join(s.Cfg.WebDir, "index.html"))
				return
			}
			if strings.HasPrefix(r.URL.Path, "/assets/") {
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			fsrv.ServeHTTP(w, r)
		})
	}
	return s.securityHeaders(s.originCheck(mux))
}

func (s *Server) securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if s.Cfg.CookieSecure {
			hd.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" && p != "null" && p != "*" { // never allow opaque/wildcard origins
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) isAppOrigin(o string) bool {
	for _, a := range s.Cfg.AppOrigins {
		if o == a {
			return true
		}
	}
	return false
}

// originCheck rejects state-changing cookie-authenticated requests from foreign origins (CSRF).
// Explicitly configured app origins (packaged TV/native apps, ECLIPSE_APP_ORIGINS) may call the API
// cross-origin only WITHOUT cookies, i.e. with a device Bearer token; CORS never allows credentials.
func (s *Server) originCheck(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" && o != s.Cfg.PublicOrigin && s.isAppOrigin(o) {
			hd := w.Header()
			hd.Set("Access-Control-Allow-Origin", o)
			hd.Add("Vary", "Origin")
			if _, err := r.Cookie(cookieName); err == nil {
				writeErr(w, 403, "cookies not allowed from app origins")
				return
			}
			if r.Method == http.MethodOptions {
				hd.Set("Access-Control-Allow-Methods", "GET, POST, DELETE")
				hd.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
				hd.Set("Access-Control-Max-Age", "600")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			h.ServeHTTP(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if o := r.Header.Get("Origin"); o != "" && o != s.Cfg.PublicOrigin {
				writeErr(w, 403, "origin not allowed")
				return
			}
			if _, err := r.Cookie(cookieName); err == nil && r.Header.Get("Origin") == "" && r.Header.Get("Sec-Fetch-Site") != "same-origin" {
				writeErr(w, 403, "origin required")
				return
			}
		}
		h.ServeHTTP(w, r)
	})
}

// ---- rate limiting ----

type limiterEntry struct {
	l    *rate.Limiter
	seen atomic.Int64 // unix nanoseconds; written concurrently by request goroutines
}

func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustProxy {
		// Use the right-most entry: it was appended by our own reverse proxy. Entries to its left
		// are client-controlled and must not be trusted (rate limiting / audit IP spoofing).
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			parts := strings.Split(xf, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); net.ParseIP(ip) != nil {
				return ip
			}
		}
	}
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return h
}

var limits = map[string]struct {
	r rate.Limit
	b int
}{
	"auth":       {rate.Every(2 * time.Second), 10},
	"pair":       {rate.Every(10 * time.Second), 5},
	"signal":     {rate.Every(100 * time.Millisecond), 60},
	"signal-dev": {rate.Every(200 * time.Millisecond), 40},
}

func (s *Server) allow(kind, key string) bool {
	k := kind + "|" + key
	v, ok := s.limiters.Load(k)
	if !ok {
		cfg := limits[kind]
		v, _ = s.limiters.LoadOrStore(k, &limiterEntry{l: rate.NewLimiter(cfg.r, cfg.b)})
	}
	e := v.(*limiterEntry)
	e.seen.Store(time.Now().UnixNano())
	return e.l.Allow()
}

func (s *Server) limit(kind string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.allow(kind, s.clientIP(r)) {
			w.Header().Set("Retry-After", "5")
			writeErr(w, 429, "rate limited")
			return
		}
		h(w, r)
	}
}

// GC removes idle limiters and expired ceremonies.
func (s *Server) GC(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.limiters.Range(func(k, v any) bool {
				if time.Since(time.Unix(0, v.(*limiterEntry).seen.Load())) > 10*time.Minute {
					s.limiters.Delete(k)
				}
				return true
			})
			s.ceremonies.Range(func(k, v any) bool {
				if time.Now().After(v.(*ceremony).expires) {
					s.ceremonies.Delete(k)
				}
				return true
			})
			s.challenges.Range(func(k, v any) bool {
				if time.Now().After(v.(time.Time)) {
					s.challenges.Delete(k)
				}
				return true
			})
			_, _ = s.Store.DB.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now() - interval '1 day'`)
		}
	}
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return errors.New("content-type must be application/json")
	}
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 512<<10))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

package cloud

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // verifying coturn's HMAC-SHA1 REST credential scheme
	"encoding/base64"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newTestServer(t *testing.T, mut ...func(*Config)) *Server {
	t.Helper()
	cfg := Config{PublicOrigin: "http://localhost:18080", RPID: "localhost", WebDir: t.TempDir(),
		SessionIdle: 30 * time.Minute, SessionMax: 12 * time.Hour, DeviceSession: 30 * time.Minute}
	for _, m := range mut {
		m(&cfg)
	}
	s, err := New(cfg, nil, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTokens(t *testing.T) {
	a, ha := NewToken()
	b, _ := NewToken()
	if len(a) != 64 || a == b {
		t.Fatalf("token %q", a)
	}
	if _, err := hex.DecodeString(a); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ha, HashToken(a)) || len(ha) != 32 {
		t.Fatal("hash mismatch")
	}
	if bytes.Equal(HashToken(a), HashToken(a+" ")) {
		t.Fatal("hash collision")
	}
	// domain separated: not a bare SHA-256 of the token
	if hex.EncodeToString(HashToken("x")) == "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881" {
		t.Fatal("token hash is not domain separated")
	}
}

func TestSecurityHeaders(t *testing.T) {
	for _, secure := range []bool{false, true} {
		s := newTestServer(t, func(c *Config) { c.CookieSecure = secure })
		h := s.securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		for _, path := range []string{"/api/me", "/"} {
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
			hd := rr.Header()
			csp := hd.Get("Content-Security-Policy")
			for _, d := range []string{"default-src 'self'", "script-src 'self'", "object-src 'none'", "frame-ancestors 'none'", "base-uri 'none'"} {
				if !strings.Contains(csp, d) {
					t.Errorf("CSP lacks %q", d)
				}
			}
			if strings.Contains(csp, "unsafe-eval") || strings.Contains(strings.Split(csp, "style-src")[0], "unsafe-inline") {
				t.Errorf("CSP allows unsafe script: %s", csp)
			}
			for k, v := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cross-Origin-Opener-Policy": "same-origin"} {
				if hd.Get(k) != v {
					t.Errorf("%s = %q", k, hd.Get(k))
				}
			}
			if !strings.Contains(hd.Get("Permissions-Policy"), "camera=()") || !strings.Contains(hd.Get("Permissions-Policy"), "microphone=()") {
				t.Error("Permissions-Policy must disable camera/microphone")
			}
			if (hd.Get("Strict-Transport-Security") != "") != secure {
				t.Errorf("HSTS presence %v with secure=%v", hd.Get("Strict-Transport-Security"), secure)
			}
			if path == "/api/me" && hd.Get("Cache-Control") != "no-store" {
				t.Error("API responses must be no-store")
			}
		}
	}
}

func TestOriginCheck(t *testing.T) {
	s := newTestServer(t)
	h := s.originCheck(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	cookie := &http.Cookie{Name: cookieName, Value: "x"}
	cases := []struct {
		name     string
		method   string
		origin   string
		fetch    string
		cookie   bool
		bearer   bool
		wantPass bool
	}{
		{"GET foreign origin", "GET", "http://evil.example", "", true, false, true},
		{"POST same origin", "POST", "http://localhost:18080", "", true, false, true},
		{"POST foreign origin with cookie", "POST", "http://evil.example", "", true, false, false},
		{"POST foreign origin bearer", "POST", "http://evil.example", "", false, true, false},
		{"DELETE foreign origin", "DELETE", "http://evil.example", "", true, false, false},
		{"POST origin null", "POST", "null", "", true, false, false},
		{"POST port mismatch", "POST", "http://localhost:18081", "", true, false, false},
		{"POST scheme mismatch", "POST", "https://localhost:18080", "", true, false, false},
		{"POST cookie no origin cross-site", "POST", "", "cross-site", true, false, false},
		{"POST cookie no origin no fetch metadata", "POST", "", "", true, false, false},
		{"POST cookie no origin same-origin fetch", "POST", "", "same-origin", true, false, true},
		{"POST bearer no origin (native client)", "POST", "", "", false, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, "/api/x", nil)
			if c.origin != "" {
				r.Header.Set("Origin", c.origin)
			}
			if c.fetch != "" {
				r.Header.Set("Sec-Fetch-Site", c.fetch)
			}
			if c.cookie {
				r.AddCookie(cookie)
			}
			if c.bearer {
				r.Header.Set("Authorization", "Bearer abc")
			}
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, r)
			if (rr.Code == 204) != c.wantPass {
				t.Fatalf("code %d", rr.Code)
			}
		})
	}
}

// Every limiter kind used in the package must be configured: an unknown kind gets a zero
// limiter that denies everything (the earlier "signal-dev" outage).
func TestLimiterKindsConfigured(t *testing.T) {
	re := regexp.MustCompile(`\b(?:limit|allow)\("([a-z-]+)"`)
	ents, _ := os.ReadDir(".")
	used := map[string]bool{}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, _ := os.ReadFile(e.Name())
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			used[m[1]] = true
		}
	}
	if len(used) < 3 {
		t.Fatalf("found only %v", used)
	}
	for k := range used {
		cfg, ok := limits[k]
		if !ok || cfg.r <= 0 || cfg.b <= 0 {
			t.Errorf("limiter kind %q used but not configured", k)
		}
	}
}

func TestRateLimit(t *testing.T) {
	s := newTestServer(t)
	n := 0
	for i := 0; i < 50; i++ {
		if s.allow("pair", "1.2.3.4") {
			n++
		}
	}
	if n != limits["pair"].b {
		t.Fatalf("burst allowed %d, want %d", n, limits["pair"].b)
	}
	if !s.allow("pair", "5.6.7.8") {
		t.Fatal("limiter not per key")
	}
	if !s.allow("auth", "1.2.3.4") {
		t.Fatal("limiter not per kind")
	}
	h := s.limit("pair", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })
	r := httptest.NewRequest("POST", "/api/x", nil)
	r.RemoteAddr = "1.2.3.4:5555"
	rr := httptest.NewRecorder()
	h(rr, r)
	if rr.Code != 429 || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("code %d", rr.Code)
	}
}

func TestClientIP(t *testing.T) {
	s := newTestServer(t)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.9:1234"
	r.Header.Set("X-Forwarded-For", "6.6.6.6")
	if ip := s.clientIP(r); ip != "10.0.0.9" {
		t.Fatalf("untrusted XFF honoured: %s", ip)
	}
}

// Behind a trusted reverse proxy that APPENDS to X-Forwarded-For (nginx $proxy_add_x_forwarded_for,
// Caddy, Traefik), the left-most entry is client-controlled. Using it lets an attacker pick a fresh
// rate-limit bucket per request.
func TestClientIPTrustProxySpoof(t *testing.T) {
	s := newTestServer(t, func(c *Config) { c.TrustProxy = true })
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.88.2.1:1234"
	r.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.7") // attacker-supplied, proxy-appended
	if ip := s.clientIP(r); ip != "203.0.113.7" {
		t.Fatalf("regression: with ECLIPSE_TRUST_PROXY=true clientIP uses the client-controlled left-most X-Forwarded-For entry (%s); rate limits and audit IPs can be spoofed. Use the right-most (proxy-added) entry.", ip)
	}
}

func TestReadJSON(t *testing.T) {
	type T struct {
		A string `json:"a"`
	}
	mk := func(ct, body string) *http.Request {
		r := httptest.NewRequest("POST", "/", strings.NewReader(body))
		if ct != "" {
			r.Header.Set("Content-Type", ct)
		}
		return r
	}
	var v T
	if err := readJSON(mk("application/json", `{"a":"x"}`), &v); err != nil || v.A != "x" {
		t.Fatal(err)
	}
	if err := readJSON(mk("application/json; charset=utf-8", `{"a":"x"}`), &v); err != nil {
		t.Fatal(err)
	}
	bad := map[string]*http.Request{
		"unknown field": mk("application/json", `{"a":"x","b":1}`),
		"text/plain":    mk("text/plain", `{"a":"x"}`), // CSRF "simple request" content type
		"form":          mk("application/x-www-form-urlencoded", `a=x`),
		"no type":       mk("", `{"a":"x"}`),
		"oversize":      mk("application/json", `{"a":"`+strings.Repeat("x", 600<<10)+`"}`),
		"malformed":     mk("application/json", `{"a":`),
	}
	for name, r := range bad {
		if err := readJSON(r, &v); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestICEServersTURNCredentials(t *testing.T) {
	s := newTestServer(t, func(c *Config) {
		c.TURNSecret = "lab-secret"
		c.TURNURLs = []string{"turn:127.0.0.1:18478?transport=udp"}
		c.STUNURLs = []string{"stun:127.0.0.1:18478"}
	})
	ice := s.iceServers("u:abc")
	if len(ice) != 2 || ice[0].Username != "" || ice[1].Username == "" {
		t.Fatalf("%+v", ice)
	}
	tu := ice[1]
	parts := strings.SplitN(tu.Username, ":", 2)
	exp, _ := strconv.ParseInt(parts[0], 10, 64)
	if d := time.Until(time.Unix(exp, 0)); d < 9*time.Minute || d > 11*time.Minute || parts[1] != "u:abc" {
		t.Fatalf("username %q (expiry in %v)", tu.Username, d)
	}
	m := hmac.New(sha1.New, []byte("lab-secret"))
	m.Write([]byte(tu.Username))
	if tu.Credential != base64.StdEncoding.EncodeToString(m.Sum(nil)) {
		t.Fatal("credential is not coturn REST HMAC")
	}
	if strings.Contains(tu.Credential+tu.Username, "lab-secret") {
		t.Fatal("secret leaked")
	}
	none := newTestServer(t, func(c *Config) { c.TURNURLs = []string{"turn:x"} })
	if got := none.iceServers("x"); len(got) != 0 {
		t.Fatalf("TURN without secret must not be advertised: %+v", got)
	}
}

func TestAuditHashUnambiguous(t *testing.T) {
	prev := make([]byte, 32)
	at := time.Unix(1796850000, 0).UTC()
	a := auditHash(prev, at, "acc", "ab", "c", "t", "d", "ip")
	variants := [][]byte{
		auditHash(prev, at, "acc", "a", "bc", "t", "d", "ip"),
		auditHash(prev, at, "acc", "ab\n1:c", "", "t", "d", "ip"),
		auditHash(prev, at.Add(time.Microsecond), "acc", "ab", "c", "t", "d", "ip"),
		auditHash(append([]byte{1}, prev[1:]...), at, "acc", "ab", "c", "t", "d", "ip"),
	}
	for i, v := range variants {
		if bytes.Equal(a, v) {
			t.Errorf("variant %d collides", i)
		}
	}
}

func TestInputHelpers(t *testing.T) {
	if got := cleanName("  a\x00b\x1fc\x7f  ", 100); got != "abc" {
		t.Fatalf("cleanName %q", got)
	}
	if got := cleanName(strings.Repeat("x", 300), 100); len(got) != 100 {
		t.Fatal("cleanName length")
	}
	for e, ok := range map[string]bool{"a@b.c": true, "owner@lab.invalid": true, "a b@c.d": false, "nope": false, "a@b@c": false, "<x>@y.z": false, "": false} {
		if reEmail.MatchString(e) != ok {
			t.Errorf("email %q", e)
		}
	}
	for k, ok := range map[string]bool{"browser": true, "mobile": true, "tv": true, "probe": true, "gateway": false, "": false} {
		if validKind(k) != ok {
			t.Errorf("kind %q", k)
		}
	}
}

// The static SPA handler must not serve files outside WebDir.
func TestStaticTraversal(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(dir+"/index.html", []byte("INDEX"), 0o644)
	_ = os.MkdirAll(dir+"/assets", 0o755)
	_ = os.WriteFile(dir+"/assets/app.js", []byte("JS"), 0o644)
	secretDir := t.TempDir()
	_ = os.WriteFile(secretDir+"/secret.txt", []byte("TOPSECRET"), 0o644)
	s := newTestServer(t, func(c *Config) { c.WebDir = dir })
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	get := func(p string) (int, string, http.Header) {
		req, _ := http.NewRequest("GET", srv.URL+p, nil)
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), resp.Header
	}
	if c, b, h := get("/assets/app.js"); c != 200 || b != "JS" || !strings.Contains(h.Get("Cache-Control"), "immutable") {
		t.Fatalf("asset: %d %q", c, b)
	}
	if c, b, h := get("/cameras/CAM-01"); c != 200 || b != "INDEX" || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("spa fallback: %d %q", c, b)
	}
	if c, _, _ := get("/assets/missing.js"); c != 404 {
		t.Fatalf("missing asset: %d", c)
	}
	for _, p := range []string{"/../" + secretDir + "/secret.txt", "/%2e%2e/%2e%2e/etc/passwd", "/..%2fsecret.txt", "/assets/../../" + secretDir + "/secret.txt"} {
		if _, b, _ := get(p); strings.Contains(b, "TOPSECRET") || strings.Contains(b, "root:") {
			t.Errorf("traversal via %q", p)
		}
	}
}

func TestAppOriginCORS(t *testing.T) {
	s := newTestServer(t, func(c *Config) { c.AppOrigins = splitList("app://tv.eclipse, null, *") })
	if len(s.Cfg.AppOrigins) != 1 {
		t.Fatalf("null/* must never be accepted as app origins: %v", s.Cfg.AppOrigins)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := s.originCheck(ok)
	do := func(method, origin string, cookie bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/api/device-auth/verify", nil)
		r.Header.Set("Origin", origin)
		if cookie {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: "x"})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	if w := do("POST", "app://tv.eclipse", false); w.Code != 200 || w.Header().Get("Access-Control-Allow-Origin") != "app://tv.eclipse" || w.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("app origin bearer request: %d %v", w.Code, w.Header())
	}
	if w := do("OPTIONS", "app://tv.eclipse", false); w.Code != 204 {
		t.Fatalf("preflight: %d", w.Code)
	}
	if w := do("POST", "app://tv.eclipse", true); w.Code != 403 {
		t.Fatalf("cookie from app origin must be refused: %d", w.Code)
	}
	if w := do("POST", "https://evil.example", false); w.Code != 403 || w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign origin: %d", w.Code)
	}
	if w := do("POST", "null", false); w.Code != 403 {
		t.Fatalf("null origin: %d", w.Code)
	}
}

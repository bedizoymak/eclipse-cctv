package cloud

// Integration tests against a real PostgreSQL. They run only when ECLIPSE_TEST_DATABASE_URL is
// set and point at a database whose name ends in "_test" (the schema is dropped and recreated).
//
//   export ECLIPSE_TEST_DATABASE_URL="postgres://eclipse:<pw>@postgres:5432/eclipse_test?sslmode=disable"
//   ECLIPSE_GO_NET=eclipse-cctv_backend ECLIPSE_GO_ENV=ECLIPSE_TEST_DATABASE_URL \
//     scripts/go.sh test ./internal/cloud/ -run Integration -count=1 -v

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"golang.org/x/time/rate"

	"eclipse.local/cctv/internal/proto"
	"eclipse.local/cctv/internal/softauthn"
)

const testOrigin = "http://localhost:18080"

type itEnv struct {
	t   *testing.T
	s   *Server
	srv *httptest.Server
	ctx context.Context
}

func setupIntegration(t *testing.T) *itEnv {
	dsn := os.Getenv("ECLIPSE_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("ECLIPSE_TEST_DATABASE_URL not set")
	}
	u, err := url.Parse(dsn)
	if err != nil || !strings.HasSuffix(strings.TrimPrefix(u.Path, "/"), "_test") {
		t.Fatal("refusing to run: database name must end in _test")
	}
	ctx := context.Background()
	st, err := OpenStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public;`); err != nil {
		t.Fatal(err)
	}
	st.DB.Close()
	st, err = OpenStore(ctx, dsn) // re-run migrations on the empty schema
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(Config{PublicOrigin: testOrigin, RPID: "localhost", WebDir: t.TempDir(), TURNSecret: "it-secret",
		TURNURLs: []string{"turn:127.0.0.1:3478"}, SessionIdle: 30 * time.Minute, SessionMax: 12 * time.Hour,
		DeviceSession: 30 * time.Minute}, st, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	// All test traffic comes from one IP; rate limiting is covered by TestRateLimit.
	saved := map[string]struct {
		r rate.Limit
		b int
	}{}
	for k, v := range limits {
		saved[k] = v
		limits[k] = struct {
			r rate.Limit
			b int
		}{rate.Inf, 1 << 20}
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(func() {
		srv.Close()
		st.DB.Close()
		for k, v := range saved {
			limits[k] = v
		}
	})
	return &itEnv{t: t, s: s, srv: srv, ctx: ctx}
}

// ---- browser-like client (cookie jar + Origin) ----

type browser struct {
	e      *itEnv
	hc     *http.Client
	origin string
	bearer string
}

func (e *itEnv) browser() *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{e: e, hc: &http.Client{Jar: jar, Timeout: 30 * time.Second}, origin: testOrigin}
}

func (b *browser) do(method, path string, body any) (int, map[string]any) {
	b.e.t.Helper()
	var rdr io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rdr = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, b.e.srv.URL+path, rdr)
	req.Header.Set("Content-Type", "application/json")
	if b.origin != "" {
		req.Header.Set("Origin", b.origin)
	}
	if b.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+b.bearer)
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		var arr []any
		if json.Unmarshal(raw, &arr) == nil {
			out = map[string]any{"list": arr}
		}
	}
	return resp.StatusCode, out
}

func (b *browser) register(path, token, email string, origin string) (int, *softauthn.Authenticator) {
	b.e.t.Helper()
	code, res := b.do("POST", path+"/begin", map[string]any{"token": token, "email": email, "display_name": email, "account_name": "IT"})
	if code != 200 {
		return code, nil
	}
	opts, _ := json.Marshal(res["options"])
	cred, a, err := softauthn.Create(opts, origin)
	if err != nil {
		b.e.t.Fatal(err)
	}
	code, _ = b.do("POST", path+"/finish", map[string]any{"ceremony": res["ceremony"], "credential": json.RawMessage(cred)})
	return code, a
}

func (b *browser) login(a *softauthn.Authenticator) int {
	b.e.t.Helper()
	code, res := b.do("POST", "/api/login/begin", map[string]any{})
	if code != 200 {
		return code
	}
	opts, _ := json.Marshal(res["options"])
	asr, err := a.Get(opts)
	if err != nil {
		b.e.t.Fatal(err)
	}
	code, _ = b.do("POST", "/api/login/finish", map[string]any{"ceremony": res["ceremony"], "credential": json.RawMessage(asr)})
	return code
}

// linkDevice redeems a link code with a fresh device key and returns a bearer client.
func (e *itEnv) linkDevice(owner *browser) (*browser, *proto.Identity) {
	e.t.Helper()
	code, res := owner.do("POST", "/api/device-links", map[string]any{})
	if code != 200 {
		e.t.Fatalf("device-links: %d %v", code, res)
	}
	link := res["code"].(string)
	dev, _ := proto.NewIdentity(proto.PrefixDevice)
	ts := proto.Now()
	sig, _ := dev.Sign(proto.DeviceAuthMessage(link, dev.ID, ts))
	nb := e.browser()
	nb.origin = ""
	code, res = nb.do("POST", "/api/device-links/redeem", map[string]any{"spki": proto.B64(dev.SPKI), "name": "probe", "kind": "probe", "code": link, "ts": ts, "sig": proto.B64(sig)})
	if code != 200 || res["device_id"] != dev.ID {
		e.t.Fatalf("redeem: %d %v", code, res)
	}
	nb.bearer = res["token"].(string)
	return nb, dev
}

// ---- fake gateway over the real WebSocket endpoint ----

type fakeGW struct {
	id      *proto.Identity
	conn    *websocket.Conn
	mu      sync.Mutex
	got     []proto.CloudMsg
	gotCh   chan proto.CloudMsg
	account string
}

func (e *itEnv) dialGateway(id *proto.Identity, enroll string, badSig bool) (*fakeGW, string) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.ctx, 10*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(e.srv.URL, "http")+"/ws/gateway", nil)
	if err != nil {
		e.t.Fatal(err)
	}
	var ch proto.CloudMsg
	if err := wsjson.Read(ctx, conn, &ch); err != nil || ch.T != "challenge" {
		e.t.Fatalf("challenge: %v %+v", err, ch)
	}
	ts := proto.Now()
	msg := proto.GatewayAuthMessage(ch.Nonce, id.ID, ts)
	if badSig {
		msg = proto.GatewayAuthMessage("other-nonce", id.ID, ts)
	}
	sig, _ := id.Sign(msg)
	_ = wsjson.Write(ctx, conn, proto.CloudMsg{T: "auth", GatewayID: id.ID, SPKI: proto.B64(id.SPKI), TS: ts, Sig: proto.B64(sig), EnrollToken: enroll, Version: "test"})
	var res proto.CloudMsg
	if err := wsjson.Read(ctx, conn, &res); err != nil {
		conn.CloseNow()
		return nil, "read: " + err.Error()
	}
	if res.T != "auth.ok" {
		conn.CloseNow()
		return nil, res.Error
	}
	g := &fakeGW{id: id, conn: conn, gotCh: make(chan proto.CloudMsg, 16), account: res.Account}
	go func() {
		for {
			var m proto.CloudMsg
			if err := wsjson.Read(context.Background(), conn, &m); err != nil {
				return
			}
			g.mu.Lock()
			g.got = append(g.got, m)
			g.mu.Unlock()
			if m.T == "req" {
				// reply with a gateway-signed marker envelope
				env, _ := proto.Seal(id.Key, map[string]any{"type": "session.answer", "echo_payload": m.Env.Payload})
				_ = wsjson.Write(context.Background(), conn, proto.CloudMsg{T: "res", ID: m.ID, Env: env})
			}
			select {
			case g.gotCh <- m:
			default:
			}
		}
	}()
	e.t.Cleanup(func() { conn.CloseNow() })
	return g, ""
}

func (g *fakeGW) wait(t *testing.T, typ string) proto.CloudMsg {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-g.gotCh:
			if m.T == typ {
				return m
			}
		case <-deadline:
			t.Fatalf("gateway did not receive %q", typ)
		}
	}
}

func (g *fakeGW) count(typ string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, m := range g.got {
		if m.T == typ {
			n++
		}
	}
	return n
}

func offerEnv(dev *proto.Identity, gw string) *proto.Envelope {
	env, _ := proto.Seal(dev.Key, proto.SessionOffer{Header: proto.Header{Type: proto.TypeSessionOffer, Gateway: gw, Device: dev.ID, TS: proto.Now(), Nonce: proto.NewNonce()}, Mode: proto.ModeControl, SDP: "v=0"})
	return env
}

// ---- the tests ----

func TestIntegrationOneTimeTokens(t *testing.T) {
	e := setupIntegration(t)
	tok, err := e.s.Store.CreateOneTimeToken(e.ctx, "invite", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var stored int
	_ = e.s.Store.DB.QueryRow(e.ctx, `SELECT count(*) FROM one_time_tokens WHERE token_hash=$1`, []byte(tok)).Scan(&stored)
	if stored != 0 {
		t.Fatal("token stored in plaintext")
	}
	if _, err := e.s.Store.CheckOneTimeToken(e.ctx, "link", tok); err == nil {
		t.Fatal("token accepted for another purpose")
	}
	redeem := func(tk string) error {
		tx, _ := e.s.Store.DB.Begin(e.ctx)
		defer tx.Rollback(e.ctx)
		_, err := e.s.Store.RedeemOneTimeToken(e.ctx, tx, "invite", tk, "it")
		if err == nil {
			err = tx.Commit(e.ctx)
		}
		return err
	}
	if err := redeem(tok); err != nil {
		t.Fatal(err)
	}
	if err := redeem(tok); err == nil {
		t.Fatal("token redeemed twice")
	}
	expired, _ := e.s.Store.CreateOneTimeToken(e.ctx, "invite", nil, nil, -time.Second)
	if _, err := e.s.Store.CheckOneTimeToken(e.ctx, "invite", expired); err == nil {
		t.Fatal("expired token valid")
	}
	if err := redeem(expired); err == nil {
		t.Fatal("expired token redeemed")
	}
}

func TestIntegrationAuditChain(t *testing.T) {
	e := setupIntegration(t)
	for i := 0; i < 5; i++ {
		e.s.Store.Audit(e.ctx, nil, "it", "action", "t", strings.Repeat("d", i), "127.0.0.1")
	}
	broken, n, err := e.s.Store.VerifyAuditChain(e.ctx)
	if err != nil || broken != 0 || n != 5 {
		t.Fatalf("chain: broken=%d n=%d err=%v", broken, n, err)
	}
	var mid int64
	_ = e.s.Store.DB.QueryRow(e.ctx, `SELECT id FROM audit_log ORDER BY id OFFSET 2 LIMIT 1`).Scan(&mid)
	_, _ = e.s.Store.DB.Exec(e.ctx, `UPDATE audit_log SET detail='rewritten' WHERE id=$1`, mid)
	if broken, _, _ := e.s.Store.VerifyAuditChain(e.ctx); broken != mid {
		t.Fatalf("tamper not detected at %d (got %d)", mid, broken)
	}
	_, _ = e.s.Store.DB.Exec(e.ctx, `UPDATE audit_log SET detail='dd' WHERE id=$1`, mid) // restore
	_, _ = e.s.Store.DB.Exec(e.ctx, `DELETE FROM audit_log WHERE id=$1`, mid)
	if broken, _, _ := e.s.Store.VerifyAuditChain(e.ctx); broken == 0 {
		t.Fatal("deleted row not detected")
	}
}

func TestIntegrationPasskeyFlow(t *testing.T) {
	e := setupIntegration(t)
	b := e.browser()
	if code, res := b.do("GET", "/api/setup/status", nil); code != 200 || res["needs_setup"] != true {
		t.Fatalf("status %d %v", code, res)
	}
	if code, _ := b.register("/api/setup", "not-a-token", "owner@it.invalid", testOrigin); code != 403 {
		t.Fatalf("bad bootstrap token: %d", code)
	}
	boot, _ := e.s.Store.CreateOneTimeToken(e.ctx, "bootstrap", nil, nil, time.Hour)
	if code, _ := b.register("/api/setup", boot, "owner@it.invalid", "http://evil.example"); code != 400 {
		t.Fatalf("passkey from wrong origin: %d", code)
	}
	evil := e.browser()
	evil.origin = "http://evil.example"
	if code, _ := evil.do("POST", "/api/setup/begin", map[string]any{"token": boot, "email": "x@y.z"}); code != 403 {
		t.Fatalf("cross-origin request: %d", code)
	}
	code, pk := b.register("/api/setup", boot, "owner@it.invalid", testOrigin)
	if code != 200 {
		t.Fatalf("setup: %d", code)
	}
	if code, _ := e.browser().register("/api/setup", boot, "second@it.invalid", testOrigin); code != 403 {
		t.Fatalf("bootstrap token reused: %d", code)
	}
	if code, res := b.do("GET", "/api/me", nil); code != 200 || res["session_kind"] != "passkey" {
		t.Fatalf("me: %d %v", code, res)
	}
	// cookie is HttpOnly + SameSite=Strict and the token is stored hashed
	u, _ := url.Parse(e.srv.URL)
	for _, c := range b.hc.Jar.Cookies(u) {
		var n int
		_ = e.s.Store.DB.QueryRow(e.ctx, `SELECT count(*) FROM sessions WHERE token_hash=$1`, []byte(c.Value)).Scan(&n)
		if n != 0 {
			t.Fatal("session token stored in plaintext")
		}
	}

	if code, _ := b.do("POST", "/api/logout", map[string]any{}); code != 200 {
		t.Fatal("logout")
	}
	if code, _ := b.do("GET", "/api/me", nil); code != 401 {
		t.Fatalf("session valid after logout: %d", code)
	}
	if code := b.login(pk); code != 200 {
		t.Fatalf("login: %d", code)
	}
	if code, _ := b.do("GET", "/api/me", nil); code != 200 {
		t.Fatal("me after login")
	}
	// idle timeout
	_, _ = e.s.Store.DB.Exec(e.ctx, `UPDATE sessions SET last_seen = now() - interval '2 hours' WHERE kind='passkey'`)
	if code, _ := b.do("GET", "/api/me", nil); code != 401 {
		t.Fatalf("idle session accepted: %d", code)
	}
	if code := b.login(pk); code != 200 {
		t.Fatal("re-login")
	}
	// cloned authenticator (counter regression) is refused
	clone := *pk
	clone.SignCount = 0
	if code := e.browser().login(&clone); code != 401 {
		t.Fatalf("cloned authenticator login: %d", code)
	}
	// assertion bound to another origin is refused
	wrong := *pk
	wrong.Origin = "http://evil.example"
	if code := e.browser().login(&wrong); code != 401 {
		t.Fatalf("wrong-origin assertion: %d", code)
	}
	// ceremony ids are single use
	code, res := b.do("POST", "/api/login/begin", map[string]any{})
	opts, _ := json.Marshal(res["options"])
	asr, _ := pk.Get(opts)
	body := map[string]any{"ceremony": res["ceremony"], "credential": json.RawMessage(asr)}
	if code, _ = b.do("POST", "/api/login/finish", body); code != 200 {
		t.Fatalf("login finish: %d", code)
	}
	if code, _ = b.do("POST", "/api/login/finish", body); code == 200 {
		t.Fatal("ceremony replayed")
	}

	// invited member: not owner
	code, res = b.do("POST", "/api/invites", map[string]any{})
	if code != 200 {
		t.Fatal("invite")
	}
	m := e.browser()
	if code, _ := m.register("/api/register", res["token"].(string), "member@it.invalid", testOrigin); code != 200 {
		t.Fatalf("member register: %d", code)
	}
	for _, p := range []string{"/api/invites", "/api/gateways/enrollments"} {
		if code, _ := m.do("POST", p, map[string]any{}); code != 403 {
			t.Errorf("member %s: %d", p, code)
		}
	}
	if code, _ := m.do("GET", "/api/audit", nil); code != 403 {
		t.Error("member read audit")
	}

	audit := map[string]bool{}
	rows, _ := e.s.Store.DB.Query(e.ctx, `SELECT action FROM audit_log`)
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		audit[a] = true
	}
	rows.Close()
	for _, a := range []string{"setup_token_rejected", "setup_passkey_rejected", "setup_completed", "login", "logout", "passkey_clone_warning", "login_failed", "invite_completed"} {
		if !audit[a] {
			t.Errorf("audit lacks %q", a)
		}
	}
	if broken, _, err := e.s.Store.VerifyAuditChain(e.ctx); broken != 0 || err != nil {
		t.Fatalf("audit chain broken at %d (%v)", broken, err)
	}
}

func TestIntegrationDevicesGatewaysSignal(t *testing.T) {
	e := setupIntegration(t)
	owner := e.browser()
	boot, _ := e.s.Store.CreateOneTimeToken(e.ctx, "bootstrap", nil, nil, time.Hour)
	if code, _ := owner.register("/api/setup", boot, "owner@it.invalid", testOrigin); code != 200 {
		t.Fatal("setup")
	}

	// --- device linking ---
	dev, devKey := e.linkDevice(owner)
	if code, res := dev.do("GET", "/api/me", nil); code != 200 || res["session_kind"] != "device" || res["device_id"] != devKey.ID {
		t.Fatalf("device me: %d %v", code, res)
	}
	for _, p := range []string{"/api/device-links", "/api/invites", "/api/gateways/enrollments"} {
		if code, _ := dev.do("POST", p, map[string]any{}); code != 403 {
			t.Errorf("device session reached passkey-only %s: %d", p, code)
		}
	}
	// link code: single use, proof bound to the code
	code, res := owner.do("POST", "/api/device-links", map[string]any{})
	link := res["code"].(string)
	k2, _ := proto.NewIdentity(proto.PrefixDevice)
	ts := proto.Now()
	wrongSig, _ := k2.Sign(proto.DeviceAuthMessage("other-code", k2.ID, ts))
	anon := e.browser()
	anon.origin = ""
	if code, _ = anon.do("POST", "/api/device-links/redeem", map[string]any{"spki": proto.B64(k2.SPKI), "name": "x", "kind": "probe", "code": link, "ts": ts, "sig": proto.B64(wrongSig)}); code != 403 {
		t.Fatalf("redeem with proof for another code: %d", code)
	}
	stale := ts - 5*60_000
	staleSig, _ := k2.Sign(proto.DeviceAuthMessage(link, k2.ID, stale))
	if code, _ = anon.do("POST", "/api/device-links/redeem", map[string]any{"spki": proto.B64(k2.SPKI), "name": "x", "kind": "probe", "code": link, "ts": stale, "sig": proto.B64(staleSig)}); code != 403 {
		t.Fatalf("redeem with stale proof: %d", code)
	}
	goodSig, _ := k2.Sign(proto.DeviceAuthMessage(link, k2.ID, ts))
	if code, _ = anon.do("POST", "/api/device-links/redeem", map[string]any{"spki": proto.B64(k2.SPKI), "name": "x", "kind": "probe", "code": link, "ts": ts, "sig": proto.B64(goodSig)}); code != 200 {
		t.Fatalf("redeem: %d", code)
	}
	k3, _ := proto.NewIdentity(proto.PrefixDevice)
	s3, _ := k3.Sign(proto.DeviceAuthMessage(link, k3.ID, ts))
	if code, _ = anon.do("POST", "/api/device-links/redeem", map[string]any{"spki": proto.B64(k3.SPKI), "name": "x", "kind": "probe", "code": link, "ts": ts, "sig": proto.B64(s3)}); code != 403 {
		t.Fatalf("link code reused: %d", code)
	}
	// device challenge login
	_, ch := anon.do("POST", "/api/device-auth/challenge", map[string]any{})
	n := ch["nonce"].(string)
	vs, _ := devKey.Sign(proto.DeviceAuthMessage(n, devKey.ID, ts))
	if code, _ = anon.do("POST", "/api/device-auth/verify", map[string]any{"device_id": devKey.ID, "nonce": n, "ts": ts, "sig": proto.B64(vs)}); code != 200 {
		t.Fatalf("device verify: %d", code)
	}
	if code, _ = anon.do("POST", "/api/device-auth/verify", map[string]any{"device_id": devKey.ID, "nonce": n, "ts": ts, "sig": proto.B64(vs)}); code != 403 {
		t.Fatalf("challenge replay: %d", code)
	}

	// --- gateway enrollment over the WebSocket ---
	gwKey, _ := proto.NewIdentity(proto.PrefixGateway)
	if _, msg := e.dialGateway(gwKey, "", false); msg != "gateway not enrolled" {
		t.Fatalf("unenrolled gateway: %q", msg)
	}
	_, res = owner.do("POST", "/api/gateways/enrollments", map[string]any{})
	enroll := res["token"].(string)
	if _, msg := e.dialGateway(gwKey, enroll, true); msg != "bad signature" {
		t.Fatalf("bad gateway signature: %q", msg)
	}
	gw, msg := e.dialGateway(gwKey, enroll, false)
	if gw == nil {
		t.Fatalf("enrollment: %s", msg)
	}
	other, _ := proto.NewIdentity(proto.PrefixGateway)
	if _, msg := e.dialGateway(other, enroll, false); msg != "invalid enrollment token" {
		t.Fatalf("enrollment token reused: %q", msg)
	}
	// browsers may not open the gateway socket (cross-site WebSocket hijacking)
	hdr := http.Header{"Origin": []string{testOrigin}}
	if _, resp, err := websocket.Dial(e.ctx, "ws"+strings.TrimPrefix(e.srv.URL, "http")+"/ws/gateway", &websocket.DialOptions{HTTPHeader: hdr}); err == nil || resp == nil || resp.StatusCode != 403 {
		t.Fatalf("browser origin accepted on gateway socket: %v", err)
	}

	// --- signaling relay ---
	env := offerEnv(devKey, gwKey.ID)
	code, res = dev.do("POST", "/api/gateways/"+gwKey.ID+"/signal", map[string]any{"env": env})
	if code != 200 {
		t.Fatalf("signal: %d %v", code, res)
	}
	req := gw.wait(t, "req")
	if req.Env.Payload != env.Payload || req.Env.Sig != env.Sig || req.Device != devKey.ID || req.Kind != "signal" {
		t.Fatal("cloud altered the envelope in transit")
	}
	if len(req.ICE) == 0 || req.ICE[0].Username == "" {
		t.Fatal("gateway got no TURN credentials")
	}
	reqs := gw.count("req")
	// signature not from the device key
	forged := offerEnv(k3, gwKey.ID)
	raw, _ := proto.UnB64(forged.Payload)
	forged.Payload = proto.B64([]byte(strings.Replace(string(raw), k3.ID, devKey.ID, 1)))
	if code, _ = dev.do("POST", "/api/gateways/"+gwKey.ID+"/signal", map[string]any{"env": forged}); code != 403 {
		t.Fatalf("forged envelope relayed: %d", code)
	}
	// envelope from another device than the session's
	ownerDev, ownerDevKey := e.linkDevice(owner)
	_ = ownerDev
	if code, _ = dev.do("POST", "/api/gateways/"+gwKey.ID+"/signal", map[string]any{"env": offerEnv(ownerDevKey, gwKey.ID)}); code != 403 {
		t.Fatalf("device used another device's envelope: %d", code)
	}
	// envelope addressed to a different gateway than the URL
	if code, _ = dev.do("POST", "/api/gateways/"+gwKey.ID+"/signal", map[string]any{"env": offerEnv(devKey, other.ID)}); code != 400 {
		t.Fatalf("gw mismatch: %d", code)
	}
	time.Sleep(200 * time.Millisecond)
	if gw.count("req") != reqs {
		t.Fatal("rejected envelopes reached the gateway")
	}

	// --- second tenant isolation ---
	tenant := e.browser()
	boot2, _ := e.s.Store.CreateOneTimeToken(e.ctx, "bootstrap", nil, nil, time.Hour)
	if code, _ := tenant.register("/api/setup", boot2, "other@it.invalid", testOrigin); code != 200 {
		t.Fatal("tenant setup")
	}
	tdev, tKey := e.linkDevice(tenant)
	if code, _ = tdev.do("POST", "/api/gateways/"+gwKey.ID+"/signal", map[string]any{"env": offerEnv(tKey, gwKey.ID)}); code != 404 {
		t.Fatalf("other tenant reached gateway: %d", code)
	}
	if _, res = tenant.do("GET", "/api/gateways", nil); len(res["list"].([]any)) != 0 {
		t.Fatal("other tenant sees gateways")
	}
	if code, _ = tenant.do("DELETE", "/api/devices/"+devKey.ID, nil); code != 404 {
		t.Fatalf("other tenant revoked a device: %d", code)
	}
	if code, _ = tenant.do("DELETE", "/api/gateways/"+gwKey.ID, nil); code != 404 {
		t.Fatalf("other tenant removed a gateway: %d", code)
	}
	_, res = tenant.do("GET", "/api/audit", nil)
	// rows written without an account (pre-authentication failures)
	anonymousActions := map[string]bool{"gateway_auth_rejected": true, "device_link_rejected": true, "login_failed": true,
		"setup_token_rejected": true, "invite_token_rejected": true, "setup_passkey_rejected": true, "invite_passkey_rejected": true}
	anonymousLeak := false
	for _, x := range res["entries"].([]any) {
		ent := x.(map[string]any)
		eb, _ := json.Marshal(ent)
		foreign := strings.Contains(string(eb), devKey.ID) || strings.Contains(string(eb), gwKey.ID) || strings.Contains(string(eb), "owner@it.invalid")
		if !foreign {
			continue
		}
		if anonymousActions[ent["action"].(string)] {
			anonymousLeak = true
			continue
		}
		t.Fatalf("audit log leaks another tenant's account-scoped record: %s", eb)
	}

	// --- revocation ---
	// review 02 N-11: a device session may not revoke the user's other devices
	if code, _ = dev.do("DELETE", "/api/devices/"+ownerDevKey.ID, nil); code != 403 {
		t.Fatalf("device token revoked another device: %d", code)
	}
	code, res = owner.do("DELETE", "/api/devices/"+devKey.ID, nil)
	if code != 200 || res["gateway_confirmation"] != "not_guaranteed" {
		t.Fatalf("revoke: %d %v", code, res)
	}
	sus := gw.wait(t, "device.suspend")
	if sus.Device != devKey.ID {
		t.Fatal("wrong device suspended")
	}
	if code, _ = dev.do("GET", "/api/me", nil); code != 401 {
		t.Fatalf("revoked device bearer still valid: %d", code)
	}
	if code, _ = dev.do("POST", "/api/gateways/"+gwKey.ID+"/signal", map[string]any{"env": offerEnv(devKey, gwKey.ID)}); code != 401 {
		t.Fatalf("revoked device signalled: %d", code)
	}
	// a revoked key cannot be re-linked
	code, res = owner.do("POST", "/api/device-links", map[string]any{})
	lc := res["code"].(string)
	rs, _ := devKey.Sign(proto.DeviceAuthMessage(lc, devKey.ID, proto.Now()))
	if code, _ = anon.do("POST", "/api/device-links/redeem", map[string]any{"spki": proto.B64(devKey.SPKI), "name": "x", "kind": "probe", "code": lc, "ts": proto.Now(), "sig": proto.B64(rs)}); code == 200 {
		t.Fatal("revoked key re-linked")
	}
	_, ch = anon.do("POST", "/api/device-auth/challenge", map[string]any{})
	n = ch["nonce"].(string)
	vs, _ = devKey.Sign(proto.DeviceAuthMessage(n, devKey.ID, proto.Now()))
	if code, _ = anon.do("POST", "/api/device-auth/verify", map[string]any{"device_id": devKey.ID, "nonce": n, "ts": proto.Now(), "sig": proto.B64(vs)}); code != 403 {
		t.Fatalf("revoked device re-authenticated: %d", code)
	}
	// audit chain intact after the whole flow
	_, res = owner.do("GET", "/api/audit", nil)
	if res["chain_ok"] != true {
		t.Fatalf("audit chain: %v", res["first_broken_id"])
	}
	t.Run("anonymous audit rows are tenant-isolated", func(t *testing.T) {
		if !anonymousLeak {
			return
		}
		t.Fatal("regression: /api/audit returns account-less (anonymous) audit rows of the whole cloud (e.g. gateway_auth_rejected, device_link_rejected with client IPs) to every account owner (observed: other tenant's gateway id in gateway_auth_rejected) — cross-tenant metadata leak in a multi-tenant deployment")
	})
}

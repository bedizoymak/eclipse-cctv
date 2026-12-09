package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // coturn's TURN REST credential scheme is defined as HMAC-SHA1.
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"eclipse.local/cctv/internal/proto"
)

// Hub tracks connected gateways and relays requests to them.
type Hub struct {
	s   *Server
	mu  sync.Mutex
	gws map[string]*gwConn
	seq atomic.Uint64
}

type gwConn struct {
	id      string
	account string
	conn    *websocket.Conn
	wmu     sync.Mutex
	pmu     sync.Mutex
	pending map[string]chan proto.CloudMsg
	since   time.Time
}

// NewHub creates a hub.
func NewHub(s *Server) *Hub { return &Hub{s: s, gws: map[string]*gwConn{}} }

// Count returns the number of connected gateways.
func (h *Hub) Count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.gws)
}

func (h *Hub) get(id string) *gwConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gws[id]
}

// Online reports whether a gateway is connected.
func (h *Hub) Online(id string) bool { return h.get(id) != nil }

func (g *gwConn) write(ctx context.Context, m proto.CloudMsg) error {
	g.wmu.Lock()
	defer g.wmu.Unlock()
	c, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return wsjson.Write(c, g.conn, m)
}

// ServeGateway handles the outbound WebSocket from a gateway.
func (h *Hub) ServeGateway(w http.ResponseWriter, r *http.Request) {
	s := h.s
	if !s.allow("auth", s.clientIP(r)) {
		writeErr(w, 429, "rate limited")
		return
	}
	// Gateways are not browsers; a browser Origin here is refused (cross-site WebSocket hijacking).
	if r.Header.Get("Origin") != "" {
		writeErr(w, 403, "origin not allowed")
		return
	}
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(1 << 20)
	ctx := r.Context()
	actx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	nonce := proto.NewNonce()
	if err := wsjson.Write(actx, conn, proto.CloudMsg{T: "challenge", Nonce: nonce}); err != nil {
		return
	}
	var auth proto.CloudMsg
	if err := wsjson.Read(actx, conn, &auth); err != nil || auth.T != "auth" {
		return
	}
	reject := func(msg string) {
		s.Store.Audit(ctx, nil, auth.GatewayID, "gateway_auth_rejected", auth.GatewayID, msg, s.clientIP(r))
		_ = wsjson.Write(actx, conn, proto.CloudMsg{T: "auth.err", Error: msg})
		conn.Close(websocket.StatusPolicyViolation, msg)
	}
	spki, err := proto.UnB64(auth.SPKI)
	if err != nil {
		reject("bad key")
		return
	}
	pub, err := proto.ParseSPKI(spki)
	if err != nil || proto.VerifyIDMatchesSPKI(proto.PrefixGateway, auth.GatewayID, spki) != nil {
		reject("bad key")
		return
	}
	sig, _ := proto.UnB64(auth.Sig)
	if d := time.Since(time.UnixMilli(auth.TS)); d > proto.MaxClockSkew || d < -proto.MaxClockSkew ||
		!proto.VerifyP1363(pub, proto.GatewayAuthMessage(nonce, auth.GatewayID, auth.TS), sig) {
		reject("bad signature")
		return
	}
	var account string
	err = s.Store.DB.QueryRow(ctx, `SELECT account_id::text FROM gateways WHERE id=$1`, auth.GatewayID).Scan(&account)
	if err != nil {
		// unknown gateway: enrollment token required
		if auth.EnrollToken == "" {
			reject("gateway not enrolled")
			return
		}
		tx, err := s.Store.DB.Begin(ctx)
		if err != nil {
			reject("db")
			return
		}
		t, err := s.Store.RedeemOneTimeToken(ctx, tx, "enroll", auth.EnrollToken, auth.GatewayID)
		if err != nil || t.AccountID == nil {
			_ = tx.Rollback(ctx)
			reject("invalid enrollment token")
			return
		}
		account = *t.AccountID
		if _, err := tx.Exec(ctx, `INSERT INTO gateways(id,account_id,spki,version,name) VALUES ($1,$2,$3,$4,$5)`, auth.GatewayID, account, spki, auth.Version, "Gateway "+auth.GatewayID[3:9]); err != nil {
			_ = tx.Rollback(ctx)
			reject("db")
			return
		}
		if err := tx.Commit(ctx); err != nil {
			reject("db")
			return
		}
		s.Store.Audit(ctx, &account, auth.GatewayID, "gateway_enrolled", auth.GatewayID, auth.Version, s.clientIP(r))
	}
	_, _ = s.Store.DB.Exec(ctx, `UPDATE gateways SET last_seen=now(), version=$2 WHERE id=$1`, auth.GatewayID, auth.Version)
	g := &gwConn{id: auth.GatewayID, account: account, conn: conn, pending: map[string]chan proto.CloudMsg{}, since: time.Now()}
	if err := g.write(ctx, proto.CloudMsg{T: "auth.ok", Account: account, ICE: s.iceServers("gw:" + g.id)}); err != nil {
		return
	}
	h.mu.Lock()
	if old := h.gws[g.id]; old != nil {
		old.conn.Close(websocket.StatusGoingAway, "replaced by new connection")
	}
	h.gws[g.id] = g
	h.mu.Unlock()
	s.Log.Info("gateway connected", "gateway", g.id)
	s.Store.Audit(ctx, &account, g.id, "gateway_connected", g.id, "", s.clientIP(r))
	defer func() {
		h.mu.Lock()
		if h.gws[g.id] == g {
			delete(h.gws, g.id)
		}
		h.mu.Unlock()
		g.pmu.Lock()
		for id, ch := range g.pending {
			close(ch)
			delete(g.pending, id)
		}
		g.pmu.Unlock()
		s.Log.Info("gateway disconnected", "gateway", g.id)
	}()
	// refresh TURN credentials periodically
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_ = g.write(ctx, proto.CloudMsg{T: "ice", ICE: s.iceServers("gw:" + g.id)})
			}
		}
	}()
	for {
		var m proto.CloudMsg
		if err := wsjson.Read(ctx, conn, &m); err != nil {
			return
		}
		switch m.T {
		case "res":
			g.pmu.Lock()
			ch := g.pending[m.ID]
			delete(g.pending, m.ID)
			g.pmu.Unlock()
			if ch != nil {
				ch <- m
			}
		case "hb":
			_, _ = s.Store.DB.Exec(ctx, `UPDATE gateways SET last_seen=now() WHERE id=$1`, g.id)
		}
	}
}

// Request sends a request to a gateway and waits for its response.
func (h *Hub) Request(ctx context.Context, gatewayID string, m proto.CloudMsg) (proto.CloudMsg, error) {
	g := h.get(gatewayID)
	if g == nil {
		return proto.CloudMsg{}, errors.New("gateway offline")
	}
	m.T = "req"
	m.ID = strconv.FormatUint(h.seq.Add(1), 36)
	ch := make(chan proto.CloudMsg, 1)
	g.pmu.Lock()
	g.pending[m.ID] = ch
	g.pmu.Unlock()
	defer func() {
		g.pmu.Lock()
		delete(g.pending, m.ID)
		g.pmu.Unlock()
	}()
	if err := g.write(ctx, m); err != nil {
		return proto.CloudMsg{}, err
	}
	select {
	case res, ok := <-ch:
		if !ok {
			return proto.CloudMsg{}, errors.New("gateway disconnected")
		}
		return res, nil
	case <-ctx.Done():
		return proto.CloudMsg{}, errors.New("gateway timeout")
	}
}

// SuspendDevice notifies every online gateway of the account (deny-only, best effort).
func (h *Hub) SuspendDevice(account, deviceID string) int {
	h.mu.Lock()
	var list []*gwConn
	for _, g := range h.gws {
		if g.account == account {
			list = append(list, g)
		}
	}
	h.mu.Unlock()
	n := 0
	for _, g := range list {
		if g.write(context.Background(), proto.CloudMsg{T: "device.suspend", Device: deviceID}) == nil {
			n++
		}
	}
	return n
}

// iceServers returns STUN plus time-limited TURN credentials (coturn use-auth-secret).
func (s *Server) iceServers(label string) []proto.ICEServer {
	var out []proto.ICEServer
	if len(s.Cfg.STUNURLs) > 0 {
		out = append(out, proto.ICEServer{URLs: s.Cfg.STUNURLs})
	}
	if len(s.Cfg.TURNURLs) > 0 && s.Cfg.TURNSecret != "" {
		user := fmt.Sprintf("%d:%s", time.Now().Add(10*time.Minute).Unix(), label)
		m := hmac.New(sha1.New, []byte(s.Cfg.TURNSecret))
		m.Write([]byte(user))
		out = append(out, proto.ICEServer{URLs: s.Cfg.TURNURLs, Username: user, Credential: base64.StdEncoding.EncodeToString(m.Sum(nil))})
	}
	return out
}

func (s *Server) handleICE(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	label := "u:" + p.User.ID[:8]
	writeJSON(w, 200, map[string]any{"ice_servers": s.iceServers(label), "ttl_s": 600})
}

func (s *Server) handleListGateways(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	rows, err := s.Store.DB.Query(r.Context(), `SELECT id, name, version, created_at, last_seen FROM gateways WHERE account_id=$1 ORDER BY created_at`, p.User.AccountID)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, ver string
		var created time.Time
		var seen *time.Time
		if err := rows.Scan(&id, &name, &ver, &created, &seen); err != nil {
			writeErr(w, 500, "db")
			return
		}
		out = append(out, map[string]any{"id": id, "name": name, "version": ver, "created_at": created, "last_seen": seen, "online": s.Hub.Online(id)})
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleCreateEnrollment(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	tok, err := s.Store.CreateOneTimeToken(r.Context(), "enroll", &p.User.AccountID, &p.User.ID, 24*time.Hour)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	s.Store.Audit(r.Context(), &p.User.AccountID, p.User.Email, "enrollment_token_created", "", "", s.clientIP(r))
	writeJSON(w, 200, map[string]any{"token": tok, "expires_in_s": 86400})
}

func (s *Server) handleDeleteGateway(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id := r.PathValue("id")
	tag, err := s.Store.DB.Exec(r.Context(), `DELETE FROM gateways WHERE id=$1 AND account_id=$2`, id, p.User.AccountID)
	if err != nil || tag.RowsAffected() == 0 {
		writeErr(w, 404, "gateway not found")
		return
	}
	if g := s.Hub.get(id); g != nil {
		g.conn.Close(websocket.StatusPolicyViolation, "gateway removed")
	}
	s.Store.Audit(r.Context(), &p.User.AccountID, p.User.Email, "gateway_removed", id, "", s.clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// handleSignal relays a signed envelope to the gateway unchanged. The cloud checks that the
// caller owns the signing device, that the device is not revoked and that the gateway belongs to
// the caller's account; it also verifies the device signature so junk never reaches the gateway.
// It cannot forge or alter envelopes: the gateway re-verifies everything against its own ACL.
func (s *Server) handleSignal(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principal(r)
		gwID := r.PathValue("id")
		var body struct {
			Env *proto.Envelope `json:"env"`
		}
		if err := readJSON(r, &body); err != nil || body.Env == nil {
			writeErr(w, 400, "bad request")
			return
		}
		hdr, err := proto.PeekHeader(body.Env)
		if err != nil || hdr.Gateway != gwID {
			writeErr(w, 400, "bad envelope")
			return
		}
		if !s.allow("signal-dev", hdr.Device) {
			writeErr(w, 429, "rate limited")
			return
		}
		if p.Kind == "device" && hdr.Device != p.DeviceID {
			writeErr(w, 403, "envelope device does not match session device")
			return
		}
		var spki []byte
		var revoked *time.Time
		err = s.Store.DB.QueryRow(r.Context(), `SELECT spki, revoked_at FROM devices WHERE id=$1 AND user_id=$2`, hdr.Device, p.User.ID).Scan(&spki, &revoked)
		if err != nil || revoked != nil {
			writeErr(w, 403, "device not registered to this user or revoked")
			return
		}
		pub, err := proto.ParseSPKI(spki)
		if err != nil {
			writeErr(w, 403, "bad device key")
			return
		}
		if _, err := proto.Open(pub, body.Env); err != nil {
			writeErr(w, 403, "bad signature")
			return
		}
		var ok bool
		_ = s.Store.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM gateways WHERE id=$1 AND account_id=$2)`, gwID, p.User.AccountID).Scan(&ok)
		if !ok {
			writeErr(w, 404, "gateway not found")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		res, err := s.Hub.Request(ctx, gwID, proto.CloudMsg{Kind: kind, Device: hdr.Device, Env: body.Env, ICE: s.iceServers("gw:" + gwID)})
		if err != nil {
			writeErr(w, 503, err.Error())
			return
		}
		if kind == "pair" {
			s.Store.Audit(r.Context(), &p.User.AccountID, p.User.Email, "pairing_relayed", gwID, hdr.Device+" "+res.Error, s.clientIP(r))
		}
		_, _ = s.Store.DB.Exec(r.Context(), `UPDATE devices SET last_seen=now() WHERE id=$1`, hdr.Device)
		if res.Error != "" {
			writeErr(w, 403, res.Error)
			return
		}
		writeJSON(w, 200, map[string]any{"env": res.Env})
	}
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	rows, err := s.Store.DB.Query(r.Context(), `SELECT id, at, actor, action, target, detail, ip FROM audit_log WHERE account_id=$1 OR account_id IS NULL ORDER BY id DESC LIMIT 300`, p.User.AccountID)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.ID, &e.At, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.IP); err != nil {
			writeErr(w, 500, "db")
			return
		}
		out = append(out, e)
	}
	broken, n, err := s.Store.VerifyAuditChain(r.Context())
	writeJSON(w, 200, map[string]any{"entries": out, "chain_ok": err == nil && broken == 0, "chain_length": n, "first_broken_id": broken})
}

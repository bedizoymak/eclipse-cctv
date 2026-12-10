package cloud

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"eclipse.local/cctv/internal/proto"
)

const cookieName = "eclipse_session"

// User implements webauthn.User.
type User struct {
	ID          string
	AccountID   string
	Email       string
	DisplayName string
	Role        string
	WebAuthnID_ []byte
	Creds       []webauthn.Credential
}

func (u *User) WebAuthnID() []byte                         { return u.WebAuthnID_ }
func (u *User) WebAuthnName() string                       { return u.Email }
func (u *User) WebAuthnDisplayName() string                { return u.DisplayName }
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Creds }

// Principal is the authenticated caller.
type Principal struct {
	User      *User
	Kind      string // passkey | device
	DeviceID  string // for device sessions
	TokenHash []byte
}

type ctxKey struct{}

func principal(r *http.Request) *Principal {
	p, _ := r.Context().Value(ctxKey{}).(*Principal)
	return p
}

func (s *Server) loadUser(ctx context.Context, where string, arg any) (*User, error) {
	u := &User{}
	err := s.Store.DB.QueryRow(ctx, `SELECT id::text, account_id::text, email, display_name, role, webauthn_id FROM users WHERE `+where, arg).
		Scan(&u.ID, &u.AccountID, &u.Email, &u.DisplayName, &u.Role, &u.WebAuthnID_)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	rows, err := s.Store.DB.Query(ctx, `SELECT data FROM credentials WHERE user_id=$1`, u.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var c webauthn.Credential
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &c) == nil {
			u.Creds = append(u.Creds, c)
		}
	}
	return u, rows.Err()
}

// authenticate resolves a cookie (passkey session) or Bearer token (device session).
func (s *Server) authenticate(r *http.Request) (*Principal, error) {
	var tok string
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		tok = strings.TrimPrefix(h, "Bearer ")
	} else if c, err := r.Cookie(cookieName); err == nil {
		tok = c.Value
	}
	if tok == "" || len(tok) > 128 {
		return nil, errors.New("no session")
	}
	h := HashToken(tok)
	var userID, kind string
	var dev *string
	var lastSeen, created time.Time
	err := s.Store.DB.QueryRow(r.Context(), `SELECT user_id::text, kind, device_id, last_seen, created_at FROM sessions
		WHERE token_hash=$1 AND NOT revoked AND expires_at > now()`, h).Scan(&userID, &kind, &dev, &lastSeen, &created)
	if err != nil {
		return nil, errors.New("invalid session")
	}
	if kind == "passkey" && time.Since(lastSeen) > s.Cfg.SessionIdle {
		_, _ = s.Store.DB.Exec(r.Context(), `UPDATE sessions SET revoked=true WHERE token_hash=$1`, h)
		return nil, errors.New("session idle timeout")
	}
	if kind == "device" && dev != nil {
		var revoked *time.Time
		if err := s.Store.DB.QueryRow(r.Context(), `SELECT revoked_at FROM devices WHERE id=$1`, *dev).Scan(&revoked); err != nil || revoked != nil {
			return nil, errors.New("device revoked")
		}
	}
	u, err := s.loadUser(r.Context(), "id=$1", userID)
	if err != nil {
		return nil, errors.New("invalid session")
	}
	if time.Since(lastSeen) > 30*time.Second {
		_, _ = s.Store.DB.Exec(r.Context(), `UPDATE sessions SET last_seen=now() WHERE token_hash=$1`, h)
	}
	p := &Principal{User: u, Kind: kind, TokenHash: h}
	if dev != nil {
		p.DeviceID = *dev
	}
	return p, nil
}

func (s *Server) authed(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		if err != nil {
			writeErr(w, 401, "unauthorized")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	}
}

func (s *Server) passkeyOnly(h http.HandlerFunc) http.HandlerFunc {
	return s.authed(func(w http.ResponseWriter, r *http.Request) {
		if principal(r).Kind != "passkey" {
			writeErr(w, 403, "passkey session required")
			return
		}
		h(w, r)
	})
}

func (s *Server) owner(h http.HandlerFunc) http.HandlerFunc {
	return s.passkeyOnly(func(w http.ResponseWriter, r *http.Request) {
		if principal(r).User.Role != "owner" {
			writeErr(w, 403, "owner role required")
			return
		}
		h(w, r)
	})
}

func (s *Server) newSession(ctx context.Context, w http.ResponseWriter, userID, kind string, deviceID *string) (string, time.Time, error) {
	tok, h := NewToken()
	ttl := s.Cfg.SessionMax
	if kind == "device" {
		ttl = s.Cfg.DeviceSession
	}
	exp := time.Now().Add(ttl)
	if _, err := s.Store.DB.Exec(ctx, `INSERT INTO sessions(token_hash,user_id,device_id,kind,expires_at) VALUES ($1,$2,$3,$4,$5)`, h, userID, deviceID, kind, exp); err != nil {
		return "", time.Time{}, err
	}
	if kind == "passkey" && w != nil {
		http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, Secure: s.Cfg.CookieSecure,
			SameSite: http.SameSiteStrictMode, Expires: exp})
	}
	return tok, exp, nil
}

// ---- WebAuthn ceremonies ----

type ceremony struct {
	data    *webauthn.SessionData
	user    *User
	purpose string // setup | invite | login
	token   string // setup/invite token (consumed on finish)
	account string // account name for setup
	expires time.Time
}

func (s *Server) putCeremony(c *ceremony) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	id := proto.B64(b)
	c.expires = time.Now().Add(5 * time.Minute)
	s.ceremonies.Store(id, c)
	return id
}

func (s *Server) takeCeremony(id, purpose string) (*ceremony, bool) {
	v, ok := s.ceremonies.LoadAndDelete(id)
	if !ok {
		return nil, false
	}
	c := v.(*ceremony)
	if c.purpose != purpose || time.Now().After(c.expires) {
		return nil, false
	}
	return c, true
}

var reEmail = regexp.MustCompile(`^[^\s@<>]{1,64}@[^\s@<>]{1,189}$`)

func cleanName(s string, max int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s))
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	var n int
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT count(*) FROM accounts`).Scan(&n)
	writeJSON(w, 200, map[string]any{"needs_setup": n == 0})
}

type beginReq struct {
	Token       string `json:"token"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	AccountName string `json:"account_name"`
}

func (s *Server) beginRegistration(w http.ResponseWriter, r *http.Request, purpose string) {
	var req beginReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	req.Email = strings.ToLower(strings.TrimSpace(req.Email))
	if !reEmail.MatchString(req.Email) {
		writeErr(w, 400, "invalid email")
		return
	}
	tokPurpose := "bootstrap"
	if purpose == "invite" {
		tokPurpose = "invite"
	}
	t, err := s.Store.CheckOneTimeToken(r.Context(), tokPurpose, strings.TrimSpace(req.Token))
	if err != nil {
		s.Store.Audit(r.Context(), nil, "anonymous", purpose+"_token_rejected", "", "", s.clientIP(r))
		writeErr(w, 403, "invalid or expired token")
		return
	}
	var exists bool
	_ = s.Store.DB.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM users WHERE email=$1)`, req.Email).Scan(&exists)
	if exists {
		writeErr(w, 409, "email already registered")
		return
	}
	waID := make([]byte, 32)
	_, _ = rand.Read(waID)
	u := &User{ID: uuid.NewString(), Email: req.Email, DisplayName: cleanName(req.DisplayName, 100), WebAuthnID_: waID, Role: "member"}
	if purpose == "setup" {
		u.Role = "owner"
	} else if t.AccountID != nil {
		u.AccountID = *t.AccountID
	}
	if u.DisplayName == "" {
		u.DisplayName = req.Email
	}
	opts, sd, err := s.WA.BeginRegistration(u,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation))
	if err != nil {
		writeErr(w, 500, "webauthn error")
		return
	}
	id := s.putCeremony(&ceremony{data: sd, user: u, purpose: purpose, token: strings.TrimSpace(req.Token), account: cleanName(req.AccountName, 100)})
	writeJSON(w, 200, map[string]any{"ceremony": id, "options": opts})
}

type finishReq struct {
	Ceremony   string          `json:"ceremony"`
	Credential json.RawMessage `json:"credential"`
}

func (s *Server) finishRegistration(w http.ResponseWriter, r *http.Request, purpose string) {
	var req finishReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	c, ok := s.takeCeremony(req.Ceremony, purpose)
	if !ok {
		writeErr(w, 400, "unknown or expired ceremony")
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBody(bytes.NewReader(req.Credential))
	if err != nil {
		writeErr(w, 400, "invalid credential")
		return
	}
	cred, err := s.WA.CreateCredential(c.user, *c.data, parsed)
	if err != nil {
		s.Store.Audit(r.Context(), nil, "anonymous", purpose+"_passkey_rejected", c.user.Email, "", s.clientIP(r))
		writeErr(w, 400, "passkey verification failed")
		return
	}
	ctx := r.Context()
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	tokPurpose := "bootstrap"
	if purpose == "invite" {
		tokPurpose = "invite"
	}
	t, err := s.Store.RedeemOneTimeToken(ctx, tx, tokPurpose, c.token, c.user.Email)
	if err != nil {
		writeErr(w, 403, "invalid or expired token")
		return
	}
	u := c.user
	if purpose == "setup" {
		u.AccountID = uuid.NewString()
		name := c.account
		if name == "" {
			name = "Home"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO accounts(id,name) VALUES ($1,$2)`, u.AccountID, name); err != nil {
			writeErr(w, 500, "db")
			return
		}
	} else if t.AccountID != nil {
		u.AccountID = *t.AccountID
	}
	if _, err := tx.Exec(ctx, `INSERT INTO users(id,account_id,email,display_name,role,webauthn_id) VALUES ($1,$2,$3,$4,$5,$6)`,
		u.ID, u.AccountID, u.Email, u.DisplayName, u.Role, u.WebAuthnID_); err != nil {
		writeErr(w, 409, "could not create user")
		return
	}
	raw, _ := json.Marshal(cred)
	if _, err := tx.Exec(ctx, `INSERT INTO credentials(id,user_id,data) VALUES ($1,$2,$3)`, cred.ID, u.ID, raw); err != nil {
		writeErr(w, 500, "db")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeErr(w, 500, "db")
		return
	}
	if _, _, err := s.newSession(ctx, w, u.ID, "passkey", nil); err != nil {
		writeErr(w, 500, "session")
		return
	}
	s.Store.Audit(ctx, &u.AccountID, u.Email, purpose+"_completed", u.ID, u.Role, s.clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "user": userView(u)})
}

func (s *Server) handleSetupBegin(w http.ResponseWriter, r *http.Request) {
	s.beginRegistration(w, r, "setup")
}
func (s *Server) handleSetupFinish(w http.ResponseWriter, r *http.Request) {
	s.finishRegistration(w, r, "setup")
}
func (s *Server) handleInviteBegin(w http.ResponseWriter, r *http.Request) {
	s.beginRegistration(w, r, "invite")
}
func (s *Server) handleInviteFinish(w http.ResponseWriter, r *http.Request) {
	s.finishRegistration(w, r, "invite")
}

func (s *Server) handleCreateInvite(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	tok, err := s.Store.CreateOneTimeToken(r.Context(), "invite", &p.User.AccountID, nil, 24*time.Hour)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	s.Store.Audit(r.Context(), &p.User.AccountID, p.User.Email, "invite_created", "", "", s.clientIP(r))
	writeJSON(w, 200, map[string]any{"token": tok, "expires_in_s": 86400})
}

func (s *Server) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	opts, sd, err := s.WA.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		writeErr(w, 500, "webauthn error")
		return
	}
	id := s.putCeremony(&ceremony{data: sd, purpose: "login"})
	writeJSON(w, 200, map[string]any{"ceremony": id, "options": opts})
}

func (s *Server) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	var req finishReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	c, ok := s.takeCeremony(req.Ceremony, "login")
	if !ok {
		writeErr(w, 400, "unknown or expired ceremony")
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBody(bytes.NewReader(req.Credential))
	if err != nil {
		writeErr(w, 400, "invalid assertion")
		return
	}
	var found *User
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := s.loadUser(r.Context(), "webauthn_id=$1", userHandle)
		if err != nil {
			return nil, err
		}
		found = u
		return u, nil
	}
	cred, err := s.WA.ValidateDiscoverableLogin(handler, *c.data, parsed)
	if err != nil || found == nil {
		s.Store.Audit(r.Context(), nil, "anonymous", "login_failed", "", "", s.clientIP(r))
		writeErr(w, 401, "login failed")
		return
	}
	if cred.Authenticator.CloneWarning {
		s.Store.Audit(r.Context(), &found.AccountID, found.Email, "passkey_clone_warning", "", "", s.clientIP(r))
		writeErr(w, 401, "authenticator counter regression; login refused")
		return
	}
	raw, _ := json.Marshal(cred)
	_, _ = s.Store.DB.Exec(r.Context(), `UPDATE credentials SET data=$1, last_used_at=now() WHERE id=$2`, raw, cred.ID)
	if _, _, err := s.newSession(r.Context(), w, found.ID, "passkey", nil); err != nil {
		writeErr(w, 500, "session")
		return
	}
	s.Store.Audit(r.Context(), &found.AccountID, found.Email, "login", "", "passkey", s.clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true, "user": userView(found)})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	_, _ = s.Store.DB.Exec(r.Context(), `UPDATE sessions SET revoked=true WHERE token_hash=$1`, p.TokenHash)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.Cfg.CookieSecure, SameSite: http.SameSiteStrictMode})
	s.Store.Audit(r.Context(), &p.User.AccountID, p.User.Email, "logout", "", p.Kind, s.clientIP(r))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func userView(u *User) map[string]any {
	return map[string]any{"id": u.ID, "email": u.Email, "display_name": u.DisplayName, "role": u.Role, "account_id": u.AccountID}
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	writeJSON(w, 200, map[string]any{"user": userView(p.User), "session_kind": p.Kind, "device_id": p.DeviceID})
}

// ---- devices ----

type deviceReq struct {
	SPKI string `json:"spki"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	Code string `json:"code,omitempty"`
	TS   int64  `json:"ts,omitempty"`
	Sig  string `json:"sig,omitempty"`
}

func validKind(k string) bool { return k == "browser" || k == "mobile" || k == "tv" || k == "probe" }

func (s *Server) insertDevice(ctx context.Context, u *User, req *deviceReq) (string, error) {
	spki, err := proto.UnB64(req.SPKI)
	if err != nil {
		return "", errors.New("bad spki")
	}
	if _, err := proto.ParseSPKI(spki); err != nil {
		return "", err
	}
	if !validKind(req.Kind) {
		return "", errors.New("bad kind")
	}
	id := proto.IDFromSPKI(proto.PrefixDevice, spki)
	tag, err := s.Store.DB.Exec(ctx, `INSERT INTO devices(id,user_id,account_id,spki,name,kind) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name WHERE devices.user_id=EXCLUDED.user_id AND devices.revoked_at IS NULL`,
		id, u.ID, u.AccountID, spki, cleanName(req.Name, 64), req.Kind)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 0 {
		return "", errors.New("device key already registered or revoked")
	}
	return id, nil
}

// handleRegisterDevice registers the calling browser's own device key (passkey session).
func (s *Server) handleRegisterDevice(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	var req deviceReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	req.Kind = "browser"
	id, err := s.insertDevice(r.Context(), p.User, &req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.Store.Audit(r.Context(), &p.User.AccountID, p.User.Email, "device_registered", id, req.Kind, s.clientIP(r))
	writeJSON(w, 200, map[string]any{"id": id})
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	q := `SELECT d.id, d.name, d.kind, d.created_at, d.revoked_at, d.last_seen, u.email FROM devices d JOIN users u ON u.id=d.user_id WHERE d.user_id=$1 ORDER BY d.created_at`
	arg := p.User.ID
	if p.User.Role == "owner" && p.Kind == "passkey" {
		q = `SELECT d.id, d.name, d.kind, d.created_at, d.revoked_at, d.last_seen, u.email FROM devices d JOIN users u ON u.id=d.user_id WHERE d.account_id=$1 ORDER BY d.created_at`
		arg = p.User.AccountID
	}
	rows, err := s.Store.DB.Query(r.Context(), q, arg)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, kind, email string
		var created time.Time
		var revoked, seen *time.Time
		if err := rows.Scan(&id, &name, &kind, &created, &revoked, &seen, &email); err != nil {
			writeErr(w, 500, "db")
			return
		}
		out = append(out, map[string]any{"id": id, "name": name, "kind": kind, "created_at": created, "revoked_at": revoked, "last_seen": seen, "owner": email})
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	id := r.PathValue("id")
	if p.Kind != "passkey" && p.DeviceID != id {
		// A stolen device token must not be able to revoke (and suspend on gateways) the user's
		// other devices: that needs a passkey session. A device may always revoke itself.
		writeErr(w, 403, "passkey session required")
		return
	}
	q := `UPDATE devices SET revoked_at=now() WHERE id=$1 AND user_id=$2 AND revoked_at IS NULL`
	arg := p.User.ID
	if p.User.Role == "owner" && p.Kind == "passkey" {
		q = `UPDATE devices SET revoked_at=now() WHERE id=$1 AND account_id=$2 AND revoked_at IS NULL`
		arg = p.User.AccountID
	}
	tag, err := s.Store.DB.Exec(r.Context(), q, id, arg)
	if err != nil || tag.RowsAffected() == 0 {
		writeErr(w, 404, "device not found")
		return
	}
	_, _ = s.Store.DB.Exec(r.Context(), `UPDATE sessions SET revoked=true WHERE device_id=$1`, id)
	n := s.Hub.SuspendDevice(p.User.AccountID, id)
	s.Store.Audit(r.Context(), &p.User.AccountID, p.User.Email, "device_revoked", id, "", s.clientIP(r))
	// The cloud can only deny. The gateways were asked to suspend the device (best effort, not a
	// guarantee): an admin device should also revoke over the E2E channel to obtain a signed receipt.
	writeJSON(w, 200, map[string]any{"revoked": id, "gateways_notified": n, "gateway_confirmation": "not_guaranteed"})
}

func (s *Server) handleCreateDeviceLink(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	tok, err := s.Store.CreateOneTimeToken(r.Context(), "link", &p.User.AccountID, &p.User.ID, 10*time.Minute)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	s.Store.Audit(r.Context(), &p.User.AccountID, p.User.Email, "device_link_created", "", "", s.clientIP(r))
	writeJSON(w, 200, map[string]any{"code": tok, "expires_in_s": 600})
}

// handleRedeemDeviceLink registers a phone/TV/probe key using a one-time link code and returns a device session.
func (s *Server) handleRedeemDeviceLink(w http.ResponseWriter, r *http.Request) {
	var req deviceReq
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	spki, err := proto.UnB64(req.SPKI)
	if err != nil {
		writeErr(w, 400, "bad spki")
		return
	}
	pub, err := proto.ParseSPKI(spki)
	if err != nil {
		writeErr(w, 400, "bad spki")
		return
	}
	devID := proto.IDFromSPKI(proto.PrefixDevice, spki)
	sig, _ := proto.UnB64(req.Sig)
	// proof of key possession bound to the link code
	if d := time.Since(time.UnixMilli(req.TS)); d > proto.MaxClockSkew || d < -proto.MaxClockSkew ||
		!proto.VerifyP1363(pub, proto.DeviceAuthMessage(req.Code, devID, req.TS), sig) {
		writeErr(w, 403, "bad proof")
		return
	}
	ctx := r.Context()
	tx, err := s.Store.DB.Begin(ctx)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	t, err := s.Store.RedeemOneTimeToken(ctx, tx, "link", strings.TrimSpace(req.Code), devID)
	if err != nil || t.UserID == nil {
		s.Store.Audit(ctx, nil, "anonymous", "device_link_rejected", devID, "", s.clientIP(r))
		writeErr(w, 403, "invalid or expired code")
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeErr(w, 500, "db")
		return
	}
	u, err := s.loadUser(ctx, "id=$1", *t.UserID)
	if err != nil {
		writeErr(w, 500, "db")
		return
	}
	if req.Kind == "" || req.Kind == "browser" {
		req.Kind = "mobile"
	}
	id, err := s.insertDevice(ctx, u, &req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	tok, exp, err := s.newSession(ctx, nil, u.ID, "device", &id)
	if err != nil {
		writeErr(w, 500, "session")
		return
	}
	s.Store.Audit(ctx, &u.AccountID, u.Email, "device_linked", id, req.Kind, s.clientIP(r))
	writeJSON(w, 200, map[string]any{"device_id": id, "token": tok, "expires_at": exp})
}

func (s *Server) handleDeviceChallenge(w http.ResponseWriter, r *http.Request) {
	n := proto.NewNonce()
	s.challenges.Store(n, time.Now().Add(2*time.Minute))
	writeJSON(w, 200, map[string]any{"nonce": n})
}

func (s *Server) handleDeviceVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DeviceID string `json:"device_id"`
		Nonce    string `json:"nonce"`
		TS       int64  `json:"ts"`
		Sig      string `json:"sig"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	v, ok := s.challenges.LoadAndDelete(req.Nonce)
	if !ok || time.Now().After(v.(time.Time)) {
		writeErr(w, 403, "unknown challenge")
		return
	}
	var spki []byte
	var userID string
	var revoked *time.Time
	if err := s.Store.DB.QueryRow(r.Context(), `SELECT spki, user_id::text, revoked_at FROM devices WHERE id=$1`, req.DeviceID).Scan(&spki, &userID, &revoked); err != nil || revoked != nil {
		writeErr(w, 403, "unknown device")
		return
	}
	pub, err := proto.ParseSPKI(spki)
	sig, _ := proto.UnB64(req.Sig)
	if err != nil || !proto.VerifyP1363(pub, proto.DeviceAuthMessage(req.Nonce, req.DeviceID, req.TS), sig) {
		writeErr(w, 403, "bad signature")
		return
	}
	tok, exp, err := s.newSession(r.Context(), nil, userID, "device", &req.DeviceID)
	if err != nil {
		writeErr(w, 500, "session")
		return
	}
	_, _ = s.Store.DB.Exec(r.Context(), `UPDATE devices SET last_seen=now() WHERE id=$1`, req.DeviceID)
	writeJSON(w, 200, map[string]any{"token": tok, "expires_at": exp})
}

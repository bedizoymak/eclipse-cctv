package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"time"

	"eclipse.local/cctv/internal/softauthn"
)

// ownerClient drives the account-owner API with a software passkey (lab/test automation only).
type ownerClient struct {
	base, origin string
	http         *http.Client
}

func newOwner(base, origin string) *ownerClient {
	jar, _ := cookiejar.New(nil)
	return &ownerClient{base: strings.TrimRight(base, "/"), origin: origin, http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
}

func (o *ownerClient) do(ctx context.Context, method, path string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, o.base+path, rdr)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", o.origin)
	resp, err := o.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (o *ownerClient) register(ctx context.Context, purpose, token, email, account string) (*softauthn.Authenticator, error) {
	var begin struct {
		Ceremony string          `json:"ceremony"`
		Options  json.RawMessage `json:"options"`
	}
	path := "/api/setup"
	if purpose == "invite" {
		path = "/api/register"
	}
	if err := o.do(ctx, "POST", path+"/begin", map[string]any{"token": token, "email": email, "display_name": email, "account_name": account}, &begin); err != nil {
		return nil, err
	}
	cred, a, err := softauthn.Create(begin.Options, o.origin)
	if err != nil {
		return nil, err
	}
	if err := o.do(ctx, "POST", path+"/finish", map[string]any{"ceremony": begin.Ceremony, "credential": cred}, nil); err != nil {
		return nil, err
	}
	return a, nil
}

func (o *ownerClient) login(ctx context.Context, a *softauthn.Authenticator) error {
	var begin struct {
		Ceremony string          `json:"ceremony"`
		Options  json.RawMessage `json:"options"`
	}
	if err := o.do(ctx, "POST", "/api/login/begin", map[string]any{}, &begin); err != nil {
		return err
	}
	cred, err := a.Get(begin.Options)
	if err != nil {
		return err
	}
	return o.do(ctx, "POST", "/api/login/finish", map[string]any{"ceremony": begin.Ceremony, "credential": cred}, nil)
}

// runOwner handles owner-* subcommands. Returns false if cmd is not an owner command.
func runOwner(cmd string) bool {
	if !strings.HasPrefix(cmd, "owner-") {
		return false
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cloud := fs.String("cloud", envOr("ECLIPSE_CLOUD", "http://localhost:18080"), "cloud base URL")
	origin := fs.String("origin", envOr("ECLIPSE_ORIGIN", "http://localhost:18080"), "WebAuthn origin")
	stateDir := fs.String("state-dir", envOr("ECLIPSE_OWNER_STATE", ".owner-state"), "owner state dir")
	token := fs.String("token", "", "setup / invite token")
	email := fs.String("email", "owner@example.invalid", "user e-mail")
	account := fs.String("account", "Lab", "account name")
	device := fs.String("device", "", "device id")
	_ = fs.Parse(os.Args[2:])
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_ = os.MkdirAll(*stateDir, 0o700)
	authPath := filepath.Join(*stateDir, "passkey.json")
	o := newOwner(*cloud, *origin)
	var out any
	var err error
	switch cmd {
	case "owner-bootstrap", "owner-register":
		purpose := "setup"
		if cmd == "owner-register" {
			purpose = "invite"
		}
		var a *softauthn.Authenticator
		a, err = o.register(ctx, purpose, *token, *email, *account)
		if err == nil {
			err = a.Save(authPath)
			out = map[string]any{"registered": *email}
		}
	default:
		a, lerr := softauthn.Load(authPath)
		if lerr != nil {
			fatal(errors.New("no owner passkey in state dir; run owner-bootstrap first"))
		}
		if err = o.login(ctx, a); err != nil {
			fatal(fmt.Errorf("passkey login: %w", err))
		}
		_ = a.Save(authPath) // sign counter
		switch cmd {
		case "owner-login":
			err = o.do(ctx, "GET", "/api/me", nil, &out)
		case "owner-enroll":
			err = o.do(ctx, "POST", "/api/gateways/enrollments", map[string]any{}, &out)
		case "owner-link":
			err = o.do(ctx, "POST", "/api/device-links", map[string]any{}, &out)
		case "owner-invite":
			err = o.do(ctx, "POST", "/api/invites", map[string]any{}, &out)
		case "owner-gateways":
			err = o.do(ctx, "GET", "/api/gateways", nil, &out)
		case "owner-devices":
			err = o.do(ctx, "GET", "/api/devices", nil, &out)
		case "owner-revoke":
			err = o.do(ctx, "DELETE", "/api/devices/"+*device, nil, &out)
		case "owner-audit":
			err = o.do(ctx, "GET", "/api/audit", nil, &out)
		case "owner-logout":
			err = o.do(ctx, "POST", "/api/logout", map[string]any{}, &out)
		default:
			err = fmt.Errorf("unknown command %s", cmd)
		}
	}
	if err != nil {
		fatal(err)
	}
	emit("", out)
	return true
}

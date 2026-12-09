// Command cloud runs Eclipse Cloud.
//
//	cloud serve                         run the HTTP/WebSocket server (default)
//	cloud setup-token                   issue a one-time bootstrap token (only while no account exists)
//	cloud enroll-token --email E        issue a gateway enrollment token for E's account (operator helper)
//	cloud device-link --email E         issue a one-time device link code for user E (operator helper)
//	cloud audit-verify                  verify the audit hash chain
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"eclipse.local/cctv/internal/cloud"
	"eclipse.local/cctv/internal/redact"
)

func main() {
	log := slog.New(redact.NewHandler(slog.NewJSONHandler(os.Stderr, nil)))
	cfg := cloud.ConfigFromEnv()
	redact.RegisterSecret(cfg.TURNSecret)
	cmd := "serve"
	args := os.Args[1:]
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := cloud.OpenStore(ctx, cfg.DSN)
	if err != nil {
		fatal(err)
	}
	switch cmd {
	case "serve":
		srv, err := cloud.New(cfg, st, log)
		if err != nil {
			fatal(err)
		}
		ensureBootstrap(ctx, st, cfg, log)
		go srv.GC(ctx)
		hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
		go func() {
			<-ctx.Done()
			c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = hs.Shutdown(c)
		}()
		log.Info("eclipse cloud listening", "addr", cfg.Listen, "origin", cfg.PublicOrigin)
		if err := hs.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fatal(err)
		}
	case "setup-token":
		var n int
		_ = st.DB.QueryRow(ctx, `SELECT count(*) FROM accounts`).Scan(&n)
		if n > 0 {
			fatal(fmt.Errorf("an account already exists; use an invite from the owner instead"))
		}
		_, _ = st.DB.Exec(ctx, `UPDATE one_time_tokens SET expires_at=now() WHERE purpose='bootstrap' AND used_at IS NULL`)
		tok, err := st.CreateOneTimeToken(ctx, "bootstrap", nil, nil, time.Hour)
		if err != nil {
			fatal(err)
		}
		st.Audit(ctx, nil, "operator", "bootstrap_token_issued", "", "cli", "local")
		fmt.Println(tok)
	case "enroll-token", "device-link":
		fs := flag.NewFlagSet(cmd, flag.ExitOnError)
		email := fs.String("email", "", "user e-mail")
		_ = fs.Parse(args)
		var uid, acc string
		if err := st.DB.QueryRow(ctx, `SELECT id::text, account_id::text FROM users WHERE email=$1`, *email).Scan(&uid, &acc); err != nil {
			fatal(fmt.Errorf("user not found"))
		}
		purpose, ttl := "enroll", 24*time.Hour
		if cmd == "device-link" {
			purpose, ttl = "link", 10*time.Minute
		}
		tok, err := st.CreateOneTimeToken(ctx, purpose, &acc, &uid, ttl)
		if err != nil {
			fatal(err)
		}
		st.Audit(ctx, &acc, "operator", purpose+"_token_issued", *email, "cli", "local")
		fmt.Println(tok)
	case "audit-verify":
		broken, n, err := st.VerifyAuditChain(ctx)
		if err != nil {
			fatal(err)
		}
		if broken != 0 {
			fmt.Printf("BROKEN at id %d (checked %d rows)\n", broken, n)
			os.Exit(2)
		}
		fmt.Printf("OK (%d rows)\n", n)
	default:
		fatal(fmt.Errorf("unknown command %q", cmd))
	}
}

// ensureBootstrap issues a first-run token when no account exists. The token is printed once to
// the log and written to <data>/SETUP_TOKEN (0600). There is no default password.
func ensureBootstrap(ctx context.Context, st *cloud.Store, cfg cloud.Config, log *slog.Logger) {
	var n, pending int
	_ = st.DB.QueryRow(ctx, `SELECT count(*) FROM accounts`).Scan(&n)
	if n > 0 {
		_ = os.Remove(filepath.Join(cfg.DataDir, "SETUP_TOKEN"))
		return
	}
	_ = st.DB.QueryRow(ctx, `SELECT count(*) FROM one_time_tokens WHERE purpose='bootstrap' AND used_at IS NULL AND expires_at > now()`).Scan(&pending)
	if pending > 0 {
		log.Info("first-time setup pending: use the token in SETUP_TOKEN or run `cloud setup-token`")
		return
	}
	tok, err := st.CreateOneTimeToken(ctx, "bootstrap", nil, nil, time.Hour)
	if err != nil {
		log.Error("bootstrap token", "err", err.Error())
		return
	}
	_ = os.MkdirAll(cfg.DataDir, 0o700)
	_ = os.WriteFile(filepath.Join(cfg.DataDir, "SETUP_TOKEN"), []byte(tok+"\n"), 0o600)
	// Printed deliberately (one-time, 1 h, only usable before any account exists).
	fmt.Fprintf(os.Stderr, "\n=== Eclipse first-time setup token (valid 1 hour, single use) ===\n%s\n=================================================================\n\n", tok)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", redact.Error(err))
	os.Exit(1)
}

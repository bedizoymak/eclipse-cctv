// Command gateway runs the Eclipse Gateway or performs local administration.
//
//	gateway run                      start the gateway (default)
//	gateway pair [--role viewer|admin] [--cameras CAM-01,CAM-02|*] [--ttl 10]
//	gateway devices list|revoke <id>|unsuspend <id>|cameras <id> <list>
//	gateway inventory [--play 6] [--parallel 3] [--out file.json]
//	gateway id                       print gateway id
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"eclipse.local/cctv/internal/gateway"
	"eclipse.local/cctv/internal/proto"
	"eclipse.local/cctv/internal/redact"
)

func main() {
	cfgPath := os.Getenv("ECLIPSE_GATEWAY_CONFIG")
	if cfgPath == "" {
		cfgPath = "/config/gateway.json"
	}
	args := os.Args[1:]
	cmd := "run"
	if len(args) > 0 {
		cmd, args = args[0], args[1:]
	}
	level := slog.LevelInfo
	if os.Getenv("ECLIPSE_DEBUG") == "1" {
		level = slog.LevelDebug
	}
	log := slog.New(redact.NewHandler(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	cfg, err := gateway.LoadConfig(cfgPath)
	if err != nil {
		fatal(err)
	}
	// Register camera secrets for literal redaction in every log line.
	for _, c := range cfg.Cameras {
		if pw, err := cfg.ReadSecret(c.PasswordSecret); err == nil {
			redact.RegisterSecret(pw)
		}
	}
	switch cmd {
	case "run":
		g, err := gateway.New(cfg, log)
		if err != nil {
			fatal(err)
		}
		log.Info("eclipse gateway starting", "version", gateway.Version, "gateway_id", g.ID.ID, "cameras", len(cfg.Cameras))
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := g.Run(ctx); err != nil {
			fatal(err)
		}
	case "id":
		id, _, err := proto.LoadOrCreateIdentity(proto.PrefixGateway, filepath.Join(cfg.KeysDir, "gateway.key"))
		if err != nil {
			fatal(err)
		}
		fmt.Println(id.ID)
	case "pair":
		fs := flag.NewFlagSet("pair", flag.ExitOnError)
		role := fs.String("role", "viewer", "viewer|admin")
		cams := fs.String("cameras", "*", "comma separated camera ids or *")
		ttl := fs.Int("ttl", 10, "minutes (max 60)")
		_ = fs.Parse(args)
		var out map[string]any
		adminCall(cfg, "POST", "/admin/pairings", map[string]any{"role": *role, "cameras": strings.Split(*cams, ","), "ttl_min": *ttl}, &out)
		fmt.Printf("Pairing code (one use, %d min, role=%s, cameras=%s):\n\n  %s\n\nEnter it in Eclipse Web/Mobile/TV on a device you trust. Do not send it through chat or e-mail.\n", *ttl, *role, *cams, out["code"])
	case "devices":
		if len(args) == 0 || args[0] == "list" {
			var out []map[string]any
			adminCall(cfg, "GET", "/admin/devices", nil, &out)
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Println(string(b))
			return
		}
		if len(args) < 2 {
			fatal(fmt.Errorf("usage: devices revoke|unsuspend|cameras <id> [list]"))
		}
		var body any
		if args[0] == "cameras" {
			if len(args) < 3 {
				fatal(fmt.Errorf("usage: devices cameras <id> CAM-01,CAM-02"))
			}
			body = map[string]any{"cameras": strings.Split(args[2], ",")}
		}
		var out map[string]any
		adminCall(cfg, "POST", "/admin/devices/"+args[1]+"/"+args[0], body, &out)
		fmt.Println("ok")
	case "inventory":
		fs := flag.NewFlagSet("inventory", flag.ExitOnError)
		play := fs.Int("play", 6, "seconds to play each stream")
		par := fs.Int("parallel", 3, "cameras probed concurrently")
		outPath := fs.String("out", "", "write JSON here")
		only := fs.String("only", "", "comma separated camera ids")
		skip := fs.Bool("onvif-only", false, "do not open RTSP streams")
		_ = fs.Parse(args)
		if *only != "" {
			keep := map[string]bool{}
			for _, x := range strings.Split(*only, ",") {
				keep[x] = true
			}
			var cs []gateway.CameraConfig
			for _, c := range cfg.Cameras {
				if keep[c.ID] {
					cs = append(cs, c)
				}
			}
			cfg.Cameras = cs
		}
		g := &gateway.Gateway{Cfg: cfg, Log: log}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		res := g.Inventory(ctx, gateway.InventoryOptions{PlaySeconds: *play, Parallel: *par, SkipStreams: *skip})
		b, _ := json.MarshalIndent(map[string]any{"generated_at": time.Now().UTC(), "cameras": res}, "", "  ")
		b = []byte(redact.String(string(b)))
		if *outPath != "" {
			if err := os.WriteFile(*outPath, b, 0o644); err != nil {
				fatal(err)
			}
		} else {
			fmt.Println(string(b))
		}
	default:
		fatal(fmt.Errorf("unknown command %q", cmd))
	}
}

func adminCall(cfg *gateway.Config, method, path string, body any, out any) {
	tok, err := os.ReadFile(filepath.Join(cfg.KeysDir, "admin.token"))
	if err != nil {
		fatal(fmt.Errorf("admin token not found (is the gateway running in this container?): %w", err))
	}
	port := "18081"
	if i := strings.LastIndex(cfg.LocalAPIAddr, ":"); i >= 0 {
		port = cfg.LocalAPIAddr[i+1:]
	}
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://127.0.0.1:"+port+path, rdr)
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		fatal(fmt.Errorf("gateway: %s", strings.TrimSpace(string(data))))
	}
	if out != nil {
		_ = json.Unmarshal(data, out)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", redact.Error(err))
	os.Exit(1)
}

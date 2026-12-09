// Command probe is a headless Eclipse device used for automated tests, the NAT lab and benchmarks.
//
//	probe link   --cloud URL --code LINKCODE [--name probe-1]
//	probe pair   --cloud URL --code EC1....
//	probe rpc    --cloud URL --gw GW --method cameras.list [--params '{}']
//	probe live   --cloud URL --gw GW --cams CAM-01,CAM-02|all --stream sub --secs 30 [--relay] [--out f.json]
//	probe play   --cloud URL --gw GW --cam CAM --rec ID --secs 10
//
// State (device key + pinned gateway keys + session token) lives in --state-dir (0600 files).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/webrtc/v4"

	"eclipse.local/cctv/internal/client"
	"eclipse.local/cctv/internal/proto"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: probe link|pair|rpc|live|play ...")
		os.Exit(2)
	}
	cmd := os.Args[1]
	if runOwner(cmd) {
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cloud := fs.String("cloud", envOr("ECLIPSE_CLOUD", "http://localhost:18080"), "cloud base URL")
	stateDir := fs.String("state-dir", envOr("ECLIPSE_PROBE_STATE", ".probe-state"), "state directory")
	code := fs.String("code", "", "link code or pairing code")
	name := fs.String("name", "probe", "device name")
	gw := fs.String("gw", "", "gateway id (default: the only pinned gateway)")
	method := fs.String("method", "gateway.info", "rpc method")
	params := fs.String("params", "{}", "rpc params JSON")
	cams := fs.String("cams", "", "comma separated cameras or 'all'")
	cam := fs.String("cam", "", "camera")
	rec := fs.String("rec", "", "recording id")
	stream := fs.String("stream", "sub", "main|sub")
	secs := fs.Int("secs", 20, "seconds to receive")
	relay := fs.Bool("relay", false, "force TURN relay (iceTransportPolicy=relay)")
	tamperMode := fs.String("tamper", "", "MITM simulation on the signed answer: sdp | sig | attacker-key (must be rejected)")
	loop := fs.Bool("loopback", false, "allow loopback ICE candidates (single-host dev)")
	out := fs.String("out", "", "write JSON result here")
	stagger := fs.Duration("stagger", 150*time.Millisecond, "delay between session opens")
	_ = fs.Parse(os.Args[2:])

	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		fatal(err)
	}
	keyPath := filepath.Join(*stateDir, "device.key")
	statePath := filepath.Join(*stateDir, "state.json")
	id, _, err := proto.LoadOrCreateIdentity(proto.PrefixDevice, keyPath)
	if err != nil {
		fatal(err)
	}
	c := client.New(*cloud, id)
	c.AllowLoopback = *loop
	tamper = tamperFunc(*tamperMode)
	if *relay {
		c.Policy = webrtc.ICETransportPolicyRelay
	}
	_ = c.LoadState(statePath)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*secs+120)*time.Second)
	defer cancel()
	c.SyncClock(ctx)
	ensureLogin := func() {
		if c.Token == "" {
			fatal(errors.New("not linked: run `probe link --code ...` first"))
		}
		var me map[string]any
		if err := c.Do(ctx, "GET", "/api/me", nil, &me); err != nil {
			if err := c.Login(ctx); err != nil {
				fatal(fmt.Errorf("login: %w", err))
			}
		}
	}
	pickGW := func() string {
		if *gw != "" {
			return *gw
		}
		for k := range c.Pins {
			return k
		}
		fatal(errors.New("no paired gateway"))
		return ""
	}
	save := func() {
		if err := c.SaveState(statePath, keyPath); err != nil {
			fatal(err)
		}
	}

	switch cmd {
	case "id":
		fmt.Println(id.ID)
	case "link":
		if err := c.RedeemLink(ctx, strings.TrimSpace(*code), *name, "probe"); err != nil {
			fatal(err)
		}
		save()
		fmt.Println(id.ID)
	case "pair":
		ensureLogin()
		p, err := c.Pair(ctx, *code, *name)
		if err != nil {
			fatal(err)
		}
		save()
		emit(*out, map[string]any{"paired": p.GatewayID, "role": p.Role, "device": id.ID})
	case "rpc":
		ensureLogin()
		s, err := c.Open(ctx, client.SessionOpts{Gateway: pickGW(), Mode: proto.ModeControl})
		if err != nil {
			fatal(err)
		}
		defer s.Close(context.Background())
		var res any
		if err := s.RPC(ctx, *method, json.RawMessage(*params), &res); err != nil {
			fatal(err)
		}
		save()
		emit(*out, res)
	case "live", "play":
		ensureLogin()
		g := pickGW()
		var list []string
		mode := proto.ModeLive
		if cmd == "play" {
			mode = proto.ModePlayback
			list = []string{*cam}
			if *cam == "" && *cams != "" {
				list = []string{strings.Split(*cams, ",")[0]}
			}
		} else if *cams == "all" || *cams == "" {
			cs, err := cameraList(ctx, c, g)
			if err != nil {
				fatal(err)
			}
			list = cs
		} else {
			list = strings.Split(*cams, ",")
		}
		res := runSessions(ctx, c, g, list, *stream, mode, *rec, time.Duration(*secs)*time.Second, *stagger)
		save()
		emit(*out, res)
	default:
		fatal(fmt.Errorf("unknown command %s", cmd))
	}
}

func cameraList(ctx context.Context, c *client.Client, gw string) ([]string, error) {
	s, err := c.Open(ctx, client.SessionOpts{Gateway: gw, Mode: proto.ModeControl})
	if err != nil {
		return nil, err
	}
	defer s.Close(context.Background())
	var cams []struct {
		ID string `json:"id"`
	}
	if err := s.RPC(ctx, "cameras.list", map[string]any{}, &cams); err != nil {
		return nil, err
	}
	var out []string
	for _, x := range cams {
		out = append(out, x.ID)
	}
	return out, nil
}

// SessionResult is the per-camera measurement.
type SessionResult struct {
	Camera        string  `json:"camera"`
	OK            bool    `json:"ok"`
	Error         string  `json:"error,omitempty"`
	SignalMs      int64   `json:"signal_ms"`        // offer creation → verified answer
	ConnectMs     int64   `json:"connect_ms"`       // open → peer connected
	FirstFrameMs  int64   `json:"first_frame_ms"`   // open → first frame received (stream init time)
	Frames        uint64  `json:"frames"`
	Keyframes     uint64  `json:"keyframes"`
	FPS           float64 `json:"fps"`
	Kbps          float64 `json:"kbps"`
	RTPPackets    uint64  `json:"rtp_packets"`
	RTPLost       uint64  `json:"rtp_lost"`
	LossPct       float64 `json:"loss_pct"`
	LatencyAvgMs  float64 `json:"latency_avg_ms,omitempty"`
	LatencyP95Ms  float64 `json:"latency_p95_ms,omitempty"`
	LatencySample int     `json:"latency_samples"`
	ICEPair       string  `json:"ice_pair"`
}

func runSessions(ctx context.Context, c *client.Client, gw string, cams []string, stream, mode, rec string, dur, stagger time.Duration) map[string]any {
	results := make([]SessionResult, len(cams))
	var wg sync.WaitGroup
	for i, cam := range cams {
		wg.Add(1)
		go func(i int, cam string) {
			defer wg.Done()
			r := SessionResult{Camera: cam}
			t0 := time.Now()
			s, err := c.Open(ctx, client.SessionOpts{Gateway: gw, Camera: cam, Stream: stream, Mode: mode, Rec: rec, Tamper: tamper})
			if err != nil {
				r.Error = err.Error()
				results[i] = r
				return
			}
			defer s.Close(context.Background())
			r.SignalMs = s.Answered.Sub(t0).Milliseconds()
			cctx, cc := context.WithTimeout(ctx, 20*time.Second)
			err = s.WaitConnected(cctx)
			cc()
			if err != nil {
				r.Error = err.Error()
				results[i] = r
				return
			}
			r.ConnectMs = time.Since(t0).Milliseconds()
			deadline := time.Now().Add(dur)
			for time.Now().Before(deadline) {
				time.Sleep(200 * time.Millisecond)
				if s.PC.ConnectionState() != webrtc.PeerConnectionStateConnected {
					break
				}
			}
			st := s.Stats.Snapshot()
			r.ICEPair, _ = s.ICEPair.Load().(string)
			r.Frames, r.Keyframes, r.RTPPackets, r.RTPLost = st.Frames, st.Keyframes, st.RTPPackets, st.RTPLost
			if !st.FirstFrame.IsZero() {
				r.FirstFrameMs = st.FirstFrame.Sub(t0).Milliseconds()
				el := st.LastFrame.Sub(st.FirstFrame).Seconds()
				if el > 0 {
					r.FPS = round(float64(st.Frames-1) / el)
					r.Kbps = round(float64(st.Bytes*8) / el / 1000)
				}
			}
			if st.RTPPackets+st.RTPLost > 0 {
				r.LossPct = round(100 * float64(st.RTPLost) / float64(st.RTPPackets+st.RTPLost))
			}
			if n := len(st.LatSamples); n > 0 {
				slices.Sort(st.LatSamples)
				var sum time.Duration
				for _, d := range st.LatSamples {
					sum += d
				}
				r.LatencyAvgMs = round(float64(sum.Microseconds()) / float64(n) / 1000)
				r.LatencyP95Ms = round(float64(st.LatSamples[int(math.Min(float64(n-1), float64(n)*0.95))].Microseconds()) / 1000)
				r.LatencySample = n
			}
			r.OK = st.Frames > 0
			results[i] = r
		}(i, cam)
		time.Sleep(stagger)
	}
	wg.Wait()
	ok := 0
	var fps, kbps []float64
	var ff []float64
	var lat []float64
	var p95 []float64
	for _, r := range results {
		if r.OK {
			ok++
			fps = append(fps, r.FPS)
			kbps = append(kbps, r.Kbps)
			ff = append(ff, float64(r.FirstFrameMs))
			if r.LatencySample > 0 {
				lat = append(lat, r.LatencyAvgMs)
				p95 = append(p95, r.LatencyP95Ms)
			}
		}
	}
	return map[string]any{
		"gateway": gw, "mode": mode, "stream": stream, "requested": len(cams), "succeeded": ok, "duration_s": dur.Seconds(),
		"summary": map[string]any{
			"fps_avg": avg(fps), "kbps_total": sum(kbps), "first_frame_ms_avg": avg(ff), "first_frame_ms_max": max0(ff),
			"latency_avg_ms": avg(lat), "latency_p95_ms_max": max0(p95),
		},
		"sessions": results,
	}
}

func avg(x []float64) float64 {
	if len(x) == 0 {
		return 0
	}
	return round(sum(x) / float64(len(x)))
}
func sum(x []float64) float64 {
	t := 0.0
	for _, v := range x {
		t += v
	}
	return round(t)
}
func max0(x []float64) float64 {
	m := 0.0
	for _, v := range x {
		m = math.Max(m, v)
	}
	return m
}
func round(f float64) float64 { return math.Round(f*100) / 100 }

func emit(path string, v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	if path != "" {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			fatal(err)
		}
	}
	fmt.Println(string(b))
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

// tamper simulates a malicious cloud / network MITM rewriting the gateway's signed answer.
var tamper func(*proto.Envelope)

func tamperFunc(mode string) func(*proto.Envelope) {
	switch mode {
	case "":
		return nil
	case "sig": // corrupt the signature
		return func(e *proto.Envelope) {
			b := []byte(e.Sig)
			if b[5] == 'A' {
				b[5] = 'B'
			} else {
				b[5] = 'A'
			}
			e.Sig = string(b)
		}
	case "sdp", "attacker-key": // swap the DTLS fingerprint (attacker terminates DTLS); optionally re-sign
		var attacker *proto.Identity
		if mode == "attacker-key" {
			attacker, _ = proto.NewIdentity(proto.PrefixGateway)
		}
		return func(e *proto.Envelope) {
			raw, err := proto.UnB64(e.Payload)
			if err != nil {
				return
			}
			var m map[string]any
			if json.Unmarshal(raw, &m) != nil {
				return
			}
			if sdp, ok := m["sdp"].(string); ok {
				i := strings.Index(sdp, "a=fingerprint:sha-256 ")
				if i >= 0 {
					j := i + len("a=fingerprint:sha-256 ")
					sdp = sdp[:j] + "00" + sdp[j+2:]
				}
				m["sdp"] = sdp
			}
			raw, _ = json.Marshal(m)
			if attacker != nil {
				ne, err := proto.Seal(attacker.Key, m)
				if err == nil {
					*e = *ne
				}
				return
			}
			e.Payload = proto.B64(raw)
		}
	}
	fatal(fmt.Errorf("unknown --tamper mode %q", mode))
	return nil
}
